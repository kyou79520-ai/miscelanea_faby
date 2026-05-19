import mysql.connector
def get_connection():
   return mysql.connector.connect(
	host="localhost",
	user="Hayro",
	password="Hayro123",
	database="miscelanea_faby"
)
