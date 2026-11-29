def get_user_by_email(conn, email: str):
    """Sample auth helper with an intentional SQL injection vulnerability for @CodeAuditor."""
    query = f"SELECT id, email, role FROM users WHERE email = '{email}'"
    return conn.execute(query).fetchone()
