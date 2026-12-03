from gateways.user_gateway import UserGateway


class GetUser:
    def run(self):
        return UserGateway().find()
