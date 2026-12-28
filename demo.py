import secrets, pathlib, subprocess, sys

env = pathlib.Path(".env")
if not env.exists():
    with env.open("x") as f:
        for name in ["OWNER_PASS", "DB_PASS", "ADMIN_KEY", "VIEW_KEY", "ANALYST_KEY"]:
            print(name + "=" + secrets.token_hex(24), file=f)
if "--llm" in sys.argv:
    config = dict(
        line.split("=", 1) for line in env.read_text().splitlines() if "=" in line
    )
    expected = {"COMPOSE_PROFILES": "llm", "MODEL_PROVIDER": "ollama"}
    for k, v in expected.items():
        if k == "COMPOSE_PROFILES" and "llm" in config.get(k, "").split(","):
            continue
        if k in config and config[k] != v:
            raise SystemExit(
                f"Existing {k} preserved. Set {k}={v} in .env to use the local model."
            )
    subprocess.run(
        ["docker", "compose", "run", "--rm", "--no-deps", "model-pull"], check=True
    )
    with env.open("a") as f:
        for k, v in expected.items():
            if k not in config:
                print(f"\n{k}={v}", file=f)
subprocess.run(["docker", "compose", "up", "-d", "--build"], check=True)
import urllib.request, time

for _ in range(60):
    try:
        for url in ["http://127.0.0.1:8000/openapi.json", "http://127.0.0.1:3000"]:
            with urllib.request.urlopen(url, timeout=3):
                pass
        break
    except OSError:
        time.sleep(1)
else:
    raise SystemExit("Startup timed out. Check docker compose logs api web")
if "MODEL_PROVIDER=ollama" in env.read_text().splitlines():
    # The API can be ready long before the GPU has loaded the model.
    print("Warming up TriageLoom's local Qwen model...", flush=True)
    warmup = """
import httpx
from local_model import ENDPOINT, MODEL

with httpx.Client(timeout=240, trust_env=False) as client:
    response = client.post(
        ENDPOINT.rsplit("/", 1)[0] + "/generate",
        json={"model": MODEL, "stream": False, "keep_alive": "5m",
              "options": {"num_ctx": 4096}},
    )
    response.raise_for_status()
    if response.json().get("done") is not True:
        raise SystemExit(1)
"""
    try:
        subprocess.run(
            ["docker", "compose", "exec", "-T", "api", "python", "-"],
            input=warmup,
            text=True,
            timeout=260,
            check=True,
        )
        print("Qwen is ready.")
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        print("Qwen warm-up failed. Check docker compose logs ollama before using AI.")
print("Open TriageLoom at http://127.0.0.1:3000 and use VIEW_KEY from .env")
