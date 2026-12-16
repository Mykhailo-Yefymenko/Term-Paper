#Read-only task API built with fast API

import json
import os
import secrets
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import HTTPBasic, HTTPBasicCredentials

from validation import is_allowed

DEFAULT_DATA_FILE = Path(__file__).parent / "data" / "data.json"
basic = HTTPBasic(auto_error=False)


def load_data(path=None):
    path = Path(path or os.environ.get("TASKAPP_DATA_FILE", DEFAULT_DATA_FILE))
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    return data["organizations"], data["users"], data["tasks"]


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

    def visible_tasks(user): #Reruns only the tasks the user is allowed to read, others left without any message
        result = []
        for task in tasks:
            if is_allowed("read", task, user, "task"):
                result.append(task)
        return result

    def get_task_or_404(task_id, user): #Returns the task ONLY if the user is allowed to read it. Otherwise returns 404
        for task in tasks:
            if task["id"] == task_id and is_allowed("read", task, user, "task"):
                return task
        raise HTTPException(404, "task not found")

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
        return visible_tasks(user)

    @app.get("/tasks/{task_id}")
    def get_task(task_id: int, user=Depends(current_user)):
        return get_task_or_404(task_id, user)

    return app


app = create_app()

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=5000)
