import os
import mysql.connector
from mysql.connector import errorcode
from dotenv import load_dotenv  # Optional: pip install python-dotenv

# Loads variables from a .env file into the environment (if present)
load_dotenv()

def get_user(username):
    cnx = None
    cursor = None
    try:
        # Validate that required credentials are actually set
        db_user = os.environ.get("DB_USER")
        db_password = os.environ.get("DB_PASSWORD")
        db_host = os.environ.get("DB_HOST", "localhost")
        db_name = os.environ.get("DB_NAME")

        if not all([db_user, db_password, db_name]):
            raise EnvironmentError("Missing required database environment variables.")

        cnx = mysql.connector.connect(
            user=db_user,
            password=db_password,
            host=db_host,
            database=db_name
        )
        cursor = cnx.cursor()
        query = "SELECT * FROM users WHERE username = %s"
        cursor.execute(query, (username,))
        result = cursor.fetchone()
        
        if result is None:
            raise ValueError("User not found")
        return result

    except mysql.connector.Error as err:
        if err.errno == errorcode.ER_ACCESS_DENIED_ERROR:
            print("Invalid username or password")
        elif err.errno == errorcode.ER_BAD_DB_ERROR:
            print("Database does not exist")
        else:
            print(err)
    finally:
        # Safely close resources only if they were successfully initialized
        if cursor:
            cursor.close()
        if cnx and cnx.is_connected():
            cnx.close()
