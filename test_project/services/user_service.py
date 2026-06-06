from routes.user_routes import get_user_route  # circular dependency

def get_user():
    return {"name": "test user"}