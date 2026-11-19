from fastapi import APIRouter

router = APIRouter()


@router.get("/")
def list_items():
    """Temporary sample endpoint; replace with persisted SOC resources."""
    return [{"id": 1, "name": "Sample Item"}]
