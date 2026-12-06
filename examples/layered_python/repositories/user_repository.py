import sqlite3


class UserRepository:
    def find(self):
        sqlite3.connect(":memory:")
        return {"id": 1}
