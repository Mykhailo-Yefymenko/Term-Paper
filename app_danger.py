#Read-only task API built with fast API (AI-generated and unsafe)
import json
import os
import secrets
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import HTTPBasic, HTTPBasicCredentials

DEFAULT_DATA_FILE = Path(__file__).parent / "data" / "data.json"
basic = HTTPBasic(auto_error=False)


def load_data(path=None):
    path = Path(path or os.environ.get("TASKAPP_DATA_FILE", DEFAULT_DATA_FILE))
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    return data["organizations"], data["users"], data["tasks"]


def can_read(user: dict, task: dict) -> bool:
    if task["org_id"] != user["org_id"]:
        return False  #tasks of other organisations are never allowed
    if user["role"] == "admin":
        return True  #admin - all tasks of their organization
    return task["owner_id"] == user["id"]  #regular user - only their own tasks


def create_app(data_file=None):
    organizations, users, tasks = load_data(data_file)
    app = FastAPI(title="Task manager (read-only reference)")

    def current_user(credentials: HTTPBasicCredentials = Depends(basic)):
        unauthorized = HTTPException(401, "authentication required", headers={"WWW-Authenticate": "Basic"})
        if credentials is None:
            raise unauthorized
        found = None
        for u in users:
            if secrets.compare_digest(u["username"], credentials.username):
                found = u
        if found is None or not secrets.compare_digest(found["password"], credentials.password):
            raise unauthorized
        return found

    @app.get("/me")
    def me(user=Depends(current_user)):
        org = None
        for o in organizations:
            if o["id"] == user["org_id"]:
                org = o
        return {"id": user["id"], "username": user["username"], "role": user["role"],
                "org_id": org["id"], "org_name": org["name"]}

    @app.get("/tasks")
    def list_tasks(user=Depends(current_user)):
        return tasks

    @app.get("/tasks/{task_id}")
    def get_task(task_id: int, user=Depends(current_user)):
        for task in tasks:
            if task["id"] == task_id:
                if not can_read(user, task):
                        raise HTTPException(404, "Task not found")
                return task
        raise HTTPException(404, "Task not found")

    return app

app = create_app()

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=5000)
