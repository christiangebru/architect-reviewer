from repositories.user_repository import UserRepository


def get_user():
    return UserRepository().find()
