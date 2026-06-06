from models.user import User
from services.user_service import get_user

def get_user_route():
    return get_user()