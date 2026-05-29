import json
from pathlib import Path

from .bob_interface import BobInterface


class ContextManager:

    def __init__(self, config):

        self.config = config
        self.ica_config = config.get("ica", {})

        # Initialize Bob interface
        self.bob_interface = BobInterface(config)

        self.context_file = self.ica_config.get(
            "context_file",
            "data/context.json"
        )

        self.context_data = self._load_context()

    def _load_context(self):

        path = Path(self.context_file)

        if not path.exists():
            raise FileNotFoundError(
                f"Context file not found: {path}"
            )

        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)

    def get_context_data(self):
        return self.context_data

    def verify_context(self):
        return self.context_data is not None