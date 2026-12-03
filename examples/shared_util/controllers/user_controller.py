from services.user_service import get_user
from utils.clock import now


def get_user_http():
    return {"user": get_user(), "at": now()}
