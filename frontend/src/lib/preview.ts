import type { Detection, GraphPayload, Investigation, SecurityEvent } from './api';

export const PREVIEW_SESSION = 'authweave-public-preview';

type Preview = {
  dashboard: unknown;
  graph: GraphPayload;
  detections: Detection[];
  events: SecurityEvent[];
  case: Investigation & { detections: Detection[]; events: SecurityEvent[] };
};

let snapshot: Promise<Preview> | undefined;

function loadPreview() {
  snapshot ??= fetch('/api/v1/preview')
    .then(response => {
      if (!response.ok) throw new Error('Could not load the synthetic investigation.');
      return response.json() as Promise<Preview>;
    })
    .catch(error => {
      snapshot = undefined;
      throw error;
    });
  return snapshot;
}

export async function readPreview(path: string, method = 'GET'): Promise<unknown> {
  if (method.toUpperCase() !== 'GET') throw new Error('The public preview is read-only.');
  const data = await loadPreview();
  const url = new URL(path, window.location.origin);
  switch (url.pathname) {
    case '/dashboard': return data.dashboard;
    case '/graph': return data.graph;
    case '/detections': return data.detections;
    case '/investigations': return [data.case];
    case '/events': {
      const search = url.searchParams.get('search')?.toLowerCase() ?? '';
      const outcome = url.searchParams.get('outcome');
      const items = data.events.filter(event =>
        (!outcome || event.outcome === outcome) &&
        [event.actor_user, event.target_user, event.source_ip, event.hostname, event.group_name]
          .some(value => (value ?? '').toLowerCase().includes(search)),
      );
      return { items, total: items.length };
    }
    default: {
      const event = data.events.find(item => url.pathname === `/events/${item.id}`);
      if (event) return event;
      if (url.pathname === `/investigations/${data.case.id}`) return data.case;
      throw new Error('This item is unavailable in the public preview.');
    }
  }
}
