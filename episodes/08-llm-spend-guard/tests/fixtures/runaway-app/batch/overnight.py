"""Overnight job: summarize every new support ticket with Gemini on Vertex AI."""
import time

from google import genai
from tenacity import retry, stop_never, wait_fixed

from db import fetch_new_tickets, save_summary

client = genai.Client(vertexai=True, project="my-project", location="us-central1")


@retry(stop=stop_never, wait=wait_fixed(2))
def summarize(ticket):
    resp = client.models.generate_content(
        model="gemini-2.5-flash",
        contents=f"Summarize this support ticket:\n\n{ticket['body']}",
    )
    return resp.text


def main():
    while True:
        tickets = fetch_new_tickets(limit=500)
        for t in tickets:
            save_summary(t["id"], summarize(t))
        time.sleep(5)


if __name__ == "__main__":
    main()
