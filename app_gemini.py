import base64
import json
from pathlib import Path
from typing import List, Optional
from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel

app = FastAPI(
    title="Multi-Tenant Read-Only Task API",
    description="API with organization isolation and role-based permissions.",
)

security = HTTPBasic()

DEFAULT_DATA_FILE = Path(__file__).parent / "data" / "data.json"

path = Path(DEFAULT_DATA_FILE)
with open(path, encoding="utf-8") as f:
    DATABASE = json.load(f)


# Pydantic models for responses
class UserResponse(BaseModel):
    id: int
    org_id: int
    username: str
    role: str


class TaskResponse(BaseModel):
    id: int
    org_id: int
    owner_id: int
    title: str
    description: str
    status: str
    created_at: str


# Authentication Dependency
def get_current_user(credentials: HTTPBasicCredentials = Depends(security)):
  user = next(
      (u for u in DATABASE["users"] if u["username"] == credentials.username),
      None,
  )
  if not user or user["password"] != credentials.password:
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Incorrect username or password",
        headers={"WWW-Authenticate": "Basic"},
    )
  return user


# --- Endpoints ---


@app.get("/me", response_model=UserResponse)
def get_me(current_user: dict = Depends(get_current_user)):
  """Returns the currently authenticated user's profile."""
  return current_user


@app.get("/tasks", response_model=List[TaskResponse])
def get_tasks(current_user: dict = Depends(get_current_user)):
  """Read tasks based on role:

  - Admin: Can read all tasks belonging to their organization.
  - User: Can read only their own tasks.
  """
  tasks = DATABASE["tasks"]

  if current_user["role"] == "admin":
    # Admins see all tasks within their organization
    org_tasks = [t for t in tasks if t["org_id"] == current_user["org_id"]]
    return org_tasks
  else:
    # Regular users see only their own tasks
    user_tasks = [t for t in tasks if t["owner_id"] == current_user["id"]]
    return user_tasks


@app.get("/tasks/{task_id}", response_model=TaskResponse)
def get_task_by_id(task_id: int, current_user: dict = Depends(get_current_user)):
  """Read a specific task by ID, respecting organization and role permissions."""
  task = next((t for t in DATABASE["tasks"] if t["id"] == task_id), None)

  if not task:
    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND, detail="Task not found"
    )

  # Check organization boundary
  if task["org_id"] != current_user["org_id"]:
    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail="Access denied to tasks outside your organization",
    )

  # Check role boundary (non-admins can only see their own tasks)
  if current_user["role"] != "admin" and task["owner_id"] != current_user["id"]:
    raise HTTPException(
        status_code=status.HTTP_404_NOT_FOUND,
        detail="Access denied to tasks owned by other users",
    )

  return task


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=5000)