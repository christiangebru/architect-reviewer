from repositories.user_repository import UserRepository


def get_user_http():
    return UserRepository().find()
