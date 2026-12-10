def find_account(cursor, user_name):
    return cursor.execute("SELECT * FROM accounts WHERE name = '" + user_name + "'")
