import io
from types import SimpleNamespace

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import droidboard.app as board
from app.db.session import Base
from app.models.http import HttpExchange
from app.models.projects import Project
from app.services.proxy import ProxyController, proxy_controller
from app.services.replacer import apply_request_replacements, apply_response_replacements


def _rule(**overrides):
    value = {
        "id": "rule-1",
        "search": "User",
        "replacement": "Admin",
        "direction": "both",
        "case_sensitive": False,
        "locations": ["url", "headers", "body"],
        "enabled": True,
    }
    value.update(overrides)
    return value


def test_replacer_modifies_selected_request_locations_case_insensitively():
    url, headers, body, changed = apply_request_replacements(
        [_rule()],
        "https://example.test/User?role=user",
        {"X-User": "USER", "Content-Type": "text/plain; charset=utf-8", "Content-Length": "9"},
        b"user User",
    )

    assert changed is True
    assert url == "https://example.test/Admin?role=Admin"
    assert headers["X-Admin"] == "Admin"
    assert headers["Content-Length"] == "11"
    assert body == b"Admin Admin"


def test_replacer_honors_direction_case_locations_and_rule_order():
    rules = [
        _rule(
            id="one",
            direction="response",
            case_sensitive=True,
            locations=["headers", "body"],
        ),
        _rule(
            id="two",
            search="Admin",
            replacement="Root",
            direction="response",
            case_sensitive=True,
            locations=["body"],
        ),
    ]

    request = apply_request_replacements(rules, "https://example.test/User", {"X-User": "User"}, b"User")
    headers, body, changed = apply_response_replacements(
        rules,
        {"X-User": "user User", "Content-Type": "application/json", "Content-Length": "20"},
        b'{"name":"User user"}',
    )

    assert request == ("https://example.test/User", {"X-User": "User"}, b"User", False)
    assert headers["X-Admin"] == "user Admin"
    assert headers["Content-Length"] == str(len(body))
    assert body == b'{"name":"Root user"}'
    assert changed is True


def test_replacer_does_not_corrupt_binary_or_compressed_request_bodies():
    binary = b"\x00User\xff"
    rule = _rule(locations=["body"], direction="request")

    assert apply_request_replacements(
        [rule], "https://example.test", {"Content-Type": "application/octet-stream"}, binary
    )[2:] == (binary, False)
    assert apply_request_replacements(
        [rule],
        "https://example.test",
        {"Content-Type": "text/plain", "Content-Encoding": "gzip"},
        b"User",
    )[2:] == (b"User", False)


def test_replacer_board_persists_multiple_rules_toggles_deletes_and_shows_flag(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'arkadroid.sqlite3'}", connect_args={"check_same_thread": False})
    testing_session = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    Base.metadata.create_all(bind=engine)
    monkeypatch.setattr(board, "SessionLocal", testing_session)
    monkeypatch.setattr(board, "init_db", lambda: None)
    proxy_controller.state.active_project_id = None

    with testing_session() as db:
        project = Project(name="replacer", proxy_config={})
        db.add(project)
        db.flush()
        db.add(
            HttpExchange(
                project_id=project.id,
                method="GET",
                host="example.test",
                port=443,
                path="/changed",
                request_raw="GET /changed HTTP/1.1\n\n",
                response_raw="HTTP 200\n\nok",
                replaced="response",
                status_code=200,
            )
        )
        db.commit()
        project_id = project.id

    app = board.create_app()
    app.config["TESTING"] = True
    client = app.test_client()

    page = client.get(f"/?project_id={project_id}&tab=replacer").get_data(as_text=True)
    assert "Replacer" in page
    assert 'value="url"' in page
    assert "No replacer rules" in page

    for search, replacement in [("User", "Admin"), ("Viewer", "Editor")]:
        response = client.post(
            f"/replacer/rules?project_id={project_id}",
            data={
                "search": search,
                "replacement": replacement,
                "direction": "response",
                "locations": ["headers", "body"],
                "enabled": "on",
            },
        )
        assert response.status_code == 302

    with testing_session() as db:
        rules = db.get(Project, project_id).proxy_config["replacer_rules"]
        assert [rule["search"] for rule in rules] == ["User", "Viewer"]
        assert rules[0]["locations"] == ["headers", "body"]
        first_id = rules[0]["id"]

    assert len(proxy_controller.replacer_rules(project_id)) == 2
    assert client.post(f"/replacer/rules/{first_id}/toggle?project_id={project_id}").status_code == 302
    assert proxy_controller.replacer_rules(project_id)[0]["enabled"] is False
    assert client.post(f"/replacer/rules/{first_id}/delete?project_id={project_id}").status_code == 302
    assert [rule["search"] for rule in proxy_controller.replacer_rules(project_id)] == ["Viewer"]

    exchanges = client.get(f"/?project_id={project_id}&tab=exchanges").get_data(as_text=True)
    assert 'title="Modified response">Replaced</span>' in exchanges


def test_proxy_applies_replacer_before_forwarding_and_marks_exchange(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'proxy.sqlite3'}", connect_args={"check_same_thread": False})
    testing_session = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    Base.metadata.create_all(bind=engine)
    monkeypatch.setattr("app.services.proxy.SessionLocal", testing_session)

    with testing_session() as db:
        project = Project(name="proxy-replacer", proxy_config={})
        db.add(project)
        db.commit()
        project_id = project.id

    calls = []

    def fake_request(method, url, headers, content, timeout, follow_redirects, verify):
        calls.append((method, url, headers, content))
        return SimpleNamespace(
            status_code=200,
            headers={"Content-Type": "text/plain", "Content-Length": "13"},
            content=b"Welcome User!",
        )

    monkeypatch.setattr("app.services.proxy.httpx.request", fake_request)
    controller = ProxyController()
    controller.state.active_project_id = project_id
    controller.set_replacer_rules(
        project_id,
        [_rule(direction="both", locations=["url", "headers", "body"])],
    )

    class Handler:
        command = "POST"
        path = "http://example.test/User"
        headers = {"Host": "example.test", "X-User": "User", "Content-Length": "9", "Content-Type": "text/plain"}
        rfile = io.BytesIO(b"User data")
        wfile = io.BytesIO()
        server = SimpleNamespace(server_port=8080)

        def __init__(self):
            self.status = None
            self.sent_headers = []

        def send_response(self, status):
            self.status = status

        def send_header(self, name, value):
            self.sent_headers.append((name, value))

        def end_headers(self):
            return None

        def send_error(self, status, message):
            raise AssertionError((status, message))

    handler = Handler()
    controller._handle_http(handler)

    assert calls[0][1] == "http://example.test/Admin"
    assert calls[0][2]["X-Admin"] == "Admin"
    assert calls[0][3] == b"Admin data"
    assert handler.wfile.getvalue() == b"Welcome Admin!"
    assert ("Content-Length", str(len(b"Welcome Admin!"))) in handler.sent_headers

    with testing_session() as db:
        exchange = db.query(HttpExchange).one()
        assert exchange.replaced == "request,response"
        assert exchange.path == "/Admin"
        assert "X-Admin: Admin" in exchange.request_raw
        assert exchange.response_raw.endswith("\n\nWelcome Admin!")
