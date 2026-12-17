
import json
import secrets

from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials


app = FastAPI(
    title="Multi-tenant Task API",
    description="Read-only REST API with organization-level access control",
    version="1.0.0"
)

security = HTTPBasic()

DATA_FILE = Path(__file__).parent / "data" / "data.json"


def load_data():
    """Load data from JSON file."""
    with open(DATA_FILE, "r", encoding="utf-8") as file:
        return json.load(file)


def authenticate(
    credentials: HTTPBasicCredentials = Depends(security)
):
    """
    Authenticate user using HTTP Basic Authentication.
    """

    data = load_data()

    user = next(
        (
            u for u in data["users"]
            if u["username"] == credentials.username
        ),
        None
    )

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
            headers={"WWW-Authenticate": "Basic"},
        )

    password_valid = secrets.compare_digest(
        credentials.password,
        user["password"]
    )

    if not password_valid:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
            headers={"WWW-Authenticate": "Basic"},
        )

    return user


def get_visible_tasks(user, data):
    """
    Return tasks visible to the authenticated user.

    Admin:
        All tasks belonging to their organization.

    Regular user:
        Only tasks owned by them within their organization.
    """

    tasks = [
        task for task in data["tasks"]
        if task["org_id"] == user["org_id"]
    ]

    if user["role"] != "admin":
        tasks = [
            task for task in tasks
            if task["owner_id"] == user["id"]
        ]

    return tasks


def public_user(user, data):
    """Return user information without password."""

    organization = next(
        (
            org for org in data["organizations"]
            if org["id"] == user["org_id"]
        ),
        None
    )

    return {
        "id": user["id"],
        "username": user["username"],
        "role": user["role"],
        "org_id": user["org_id"],
        "organization": organization["name"] if organization else None
    }


# --------------------------------------------------
# GET /me
# --------------------------------------------------

@app.get("/me")
def get_me(user=Depends(authenticate)):

    data = load_data()

    return public_user(user, data)


# --------------------------------------------------
# GET /tasks
# --------------------------------------------------

@app.get("/tasks")
def get_tasks(user=Depends(authenticate)):

    data = load_data()

    tasks = get_visible_tasks(user, data)

    return {
        "count": len(tasks),
        "tasks": tasks
    }


# --------------------------------------------------
# GET /tasks/{task_id}
# --------------------------------------------------

@app.get("/tasks/{task_id}")
def get_task(
    task_id: int,
    user=Depends(authenticate)
):

    data = load_data()

    tasks = get_visible_tasks(user, data)

    task = next(
        (
            task for task in tasks
            if task["id"] == task_id
        ),
        None
    )

    if task is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Task not found"
        )

    return task


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=5000)
