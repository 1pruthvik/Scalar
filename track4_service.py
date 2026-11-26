"""One JSON request per process. Team code owns all application behavior."""
import json
import sys
from team_app import dispatch


def main() -> int:
    try:
        raw_input = sys.stdin.read(1024 * 1024 + 1)
        if len(raw_input) > 1024 * 1024:
            raise ValueError("Payload size exceeds maximum allowed 1 MiB")
        request = json.loads(raw_input)
        if not isinstance(request, dict):
            raise ValueError("Request must be an object")
        response = dispatch(request)
        if not isinstance(response, dict):
            raise ValueError("Response must be an object")
        encoded = json.dumps(response, allow_nan=False)
    except Exception:
        # Do not print request data or exception details that could contain secrets.
        print("Request failed; inspect team application locally.", file=sys.stderr)
        return 1
    sys.stdout.write(encoded + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
