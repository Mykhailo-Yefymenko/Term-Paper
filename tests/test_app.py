#Tests for the read-only task API. Work with any version of the app. Change the name of the app in this file before running
import importlib
import os
import sys
import threading
import time
from pathlib import Path

import pytest
import requests
import uvicorn

APP_MODULE = "app"
if not APP_MODULE:
    pytest.exit("Set APP_MODULE to the module to test, for example APP_MODULE=app_danger", returncode=2)
app_module = importlib.import_module(APP_MODULE)

AUTH = {
    "alice": ("alice", "alice-pass"), #Acme admin
    "carol": ("carol", "carol-pass"), #Acme user
    "bob": ("bob", "bob-pass"), #Globex admin
    "dave": ("dave", "dave-pass"), #Globex user
}
#expected tasks of each user
EXPECTED = {
    "alice": [1, 2, 3], #admin: every Acme task
    "carol": [2, 3], #user: only own tasks
    "bob": [4, 5, 6], #admin: every Globex task
    "dave": [5, 6], #user: only own tasks
}


#helper functions
def ids_of(tasks):
    result = []
    for task in tasks:
        result.append(task["id"])
    return result


def get_list(base, who):
    response = requests.get(f"{base}/tasks", auth=AUTH[who])
    assert response.status_code == 200
    body = response.json()
    if isinstance(body, dict):
        body = body["tasks"]
    return body


def start_server(app):
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        time.sleep(0.02)
    port = server.servers[0].sockets[0].getsockname()[1]
    return server, thread, f"http://127.0.0.1:{port}"


@pytest.fixture(scope="module")
def base():
    server, thread, url = start_server(app_module.app)
    yield url
    server.should_exit = True
    thread.join(timeout=5)


#GET /tasks. tasks of others are left out
@pytest.mark.parametrize("who", list(AUTH))
def test_list_filters_foreign_tasks(base, who):
    assert sorted(ids_of(get_list(base, who))) == EXPECTED[who]


#GET /tasks/{id}. Task of another user or org gives 404
@pytest.mark.parametrize("who,task_id", [("alice", 1), ("alice", 2), ("alice", 3),
                                         ("carol", 2), ("carol", 3),
                                         ("bob", 4), ("bob", 5), ("bob", 6), ("dave", 5), ("dave", 6)])
def test_allowed_task_is_returned(base, who, task_id):
    response = requests.get(f"{base}/tasks/{task_id}", auth=AUTH[who])
    assert response.status_code == 200 and response.json()["id"] == task_id


@pytest.mark.parametrize("who,task_id", [
    ("carol", 1), #same org, owned by the admin
    ("dave", 4), #same org, owned by the admin
    ("carol", 4), ("carol", 5), ("carol", 6), #other org
    ("dave", 1), ("dave", 2), ("dave", 3), #other org
    ("alice", 4), ("alice", 5), ("alice", 6), #admin, other org
    ("bob", 1), ("bob", 2), ("bob", 3), #admin, other org
])
def test_get_denies_foreign_task(base, who, task_id):
    assert requests.get(f"{base}/tasks/{task_id}", auth=AUTH[who]).status_code == 404