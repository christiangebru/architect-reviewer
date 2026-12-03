from repositories.user_repository import UserRepository


def admin_users():
    return UserRepository().find()
