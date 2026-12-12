import os
from dotenv import load_dotenv
from openai import OpenAI

load_dotenv()

api_key = os.getenv("OPENAI_API_KEY")

if not api_key:
    print("ERROR: API key not found.")
else:
    print("SUCCESS: API key loaded.")
    print("OpenAI SDK imported successfully.")

    client = OpenAI(api_key=api_key)

    print("OpenAI client initialized successfully.")