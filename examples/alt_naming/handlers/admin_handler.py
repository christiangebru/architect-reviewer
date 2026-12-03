from gateways.user_gateway import UserGateway


def handle_admin():
    return UserGateway().find()
