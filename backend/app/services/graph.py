from __future__ import annotations

from typing import Any

import networkx as nx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import SecurityEvent


def build_identity_graph(db: Session, limit: int = 1500) -> dict[str, Any]:
    events = list(db.scalars(select(SecurityEvent).order_by(SecurityEvent.occurred_at.desc()).limit(limit)).all())
    graph = nx.MultiDiGraph()

    def node(node_id: str, label: str, kind: str, **attrs: Any) -> None:
        if not graph.has_node(node_id):
            graph.add_node(node_id, label=label, kind=kind, **attrs)

    def edge(source: str, target: str, relation: str, event: SecurityEvent) -> None:
        key = f"{source}|{target}|{relation}"
        if graph.has_edge(source, target, key=key):
            data = graph[source][target][key]
            data["event_count"] += 1
            data["event_ids"].append(event.id)
            data["last_seen"] = max(data["last_seen"], event.occurred_at.isoformat())
        else:
            graph.add_edge(source, target, key=key, relation=relation, event_count=1,
                           event_ids=[event.id], last_seen=event.occurred_at.isoformat())

    for event in events:
        actor = event.actor_user or event.target_user
        target = event.target_user
        logon_observed = event.event_code in {"4624", "4625", "4648"}
        successful_logon = event.event_code == "4624" and event.outcome == "success"
        failed_logon = event.event_code == "4625" or event.outcome == "failure"
        if event.source_ip and actor and logon_observed:
            ip_id = f"ip:{event.source_ip}"
            user_id = f"user:{actor.lower()}"
            node(ip_id, event.source_ip, "ip")
            node(user_id, actor, "user")
            relation = "AUTHENTICATED_TO" if successful_logon else (
                "FAILED_LOGON" if failed_logon else "ATTEMPTED_LOGON"
            )
            edge(ip_id, user_id, relation, event)
        if event.hostname and actor:
            user_id = f"user:{actor.lower()}"
            host_id = f"host:{event.hostname.lower()}"
            node(user_id, actor, "user")
            node(host_id, event.hostname, "device")
            relation = "ACCESSED_DEVICE" if successful_logon else (
                "ATTEMPTED_LOGON_ON" if logon_observed else "OBSERVED_ON_DEVICE"
            )
            edge(user_id, host_id, relation, event)
        if successful_logon and actor and event.logon_id and event.logon_id.strip().lower() not in {"", "0", "0x0", "-"}:
            user_id = f"user:{actor.lower()}"
            session_id = f"session:{(event.hostname or 'unknown').lower()}:{event.logon_id}"
            node(user_id, actor, "user")
            node(session_id, f"Session {event.logon_id}", "session", logon_id=event.logon_id)
            edge(user_id, session_id, "ESTABLISHED_SESSION", event)
            if event.hostname:
                host_id = f"host:{event.hostname.lower()}"
                node(host_id, event.hostname, "device")
                edge(session_id, host_id, "ON_DEVICE", event)
        if event.event_code == "4720" and actor and target:
            actor_id = f"user:{actor.lower()}"
            target_id = f"user:{target.lower()}"
            node(actor_id, actor, "user")
            node(target_id, target, "user")
            edge(actor_id, target_id, "CREATED_ACCOUNT", event)
        if event.event_code in {"4728", "4732", "4756"} and target and event.group_name:
            user_id = f"user:{target.lower()}"
            group_id = f"group:{event.group_name.lower()}"
            node(user_id, target, "user")
            node(group_id, event.group_name, "group")
            edge(user_id, group_id, "MEMBER_OF", event)
            if actor:
                actor_id = f"user:{actor.lower()}"
                node(actor_id, actor, "user")
                edge(actor_id, user_id, "MODIFIED_MEMBERSHIP", event)

    nodes = []
    for node_id, attrs in graph.nodes(data=True):
        nodes.append({"data": {"id": node_id, **attrs}})
    edges = []
    for source, target, key, attrs in graph.edges(keys=True, data=True):
        edges.append({"data": {"id": key, "source": source, "target": target, **attrs}})
    kind_counts = dict(sorted({kind: sum(1 for _, a in graph.nodes(data=True) if a["kind"] == kind) for kind in {a["kind"] for _, a in graph.nodes(data=True)}}.items()))
    return {"elements": {"nodes": nodes, "edges": edges}, "stats": {"nodes": len(nodes), "edges": len(edges), "event_count": len(events), "entity_types": kind_counts}}
