from models.user import User
from routes.user_routes import get_user_route  # ❌ creates cycle

def get_user():
    return User()