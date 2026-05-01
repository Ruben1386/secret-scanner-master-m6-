"""Modulo de control SIN secretos. El scanner debe reportar 0 hallazgos."""
import os


def get_db_connection():
    return os.environ["DATABASE_URL"]


def get_api_key():
    return os.environ.get("API_KEY", "")


def add(a, b):
    return a + b


def main():
    print("Hello, world.")
    print(f"Suma: {add(2, 3)}")


if __name__ == "__main__":
    main()
