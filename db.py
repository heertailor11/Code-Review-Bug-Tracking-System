"""
db.py  –  MS SQL Server connection helper
Server : LAPTOP-OUADV042
Auth   : Windows Authentication (trusted_connection=yes)
Driver : ODBC Driver 17 for SQL Server  (installed on the Windows host)
"""
import pyodbc

_CONNECTION_STRING = (
    "DRIVER={ODBC Driver 17 for SQL Server};"
    "SERVER=LAPTOP-OUADV042;"
    "DATABASE=CodeReviewDB;"
    "Trusted_Connection=yes;"
)


def get_connection():
    """Return a live pyodbc connection."""
    return pyodbc.connect(_CONNECTION_STRING)


def execute_query(sql: str, params: tuple = (), fetchone: bool = False,
                  fetchall: bool = False, commit: bool = False):
    """
    Convenience wrapper.
    Returns rows (list of dicts) when fetchall=True,
            a single dict when fetchone=True,
            lastrowid (int) when commit=True,
            None otherwise.
    """
    conn = get_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(sql, params)
        if commit:
            conn.commit()
            # For INSERT return the new PK
            try:
                cursor.execute("SELECT @@IDENTITY")
                row = cursor.fetchone()
                return int(row[0]) if row and row[0] is not None else None
            except Exception:
                return None
        if fetchone:
            row = cursor.fetchone()
            if row is None:
                return None
            cols = [c[0] for c in cursor.description]
            return dict(zip(cols, row))
        if fetchall:
            rows = cursor.fetchall()
            cols = [c[0] for c in cursor.description]
            return [dict(zip(cols, r)) for r in rows]
        return None
    finally:
        cursor.close()
        conn.close()
