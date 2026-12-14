from app.celery_app import celery_app
from app.db import SessionLocal
from app.services.detection import run_detection


@celery_app.task(name="authweave.run_detection")
def run_detection_task() -> dict[str, int]:
    db = SessionLocal()
    try:
        result = run_detection(db)
        db.commit()
        return result
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
