import sqlite3


class UserGateway:
    def find(self):
        sqlite3.connect(":memory:")
        return {"id": 1}
