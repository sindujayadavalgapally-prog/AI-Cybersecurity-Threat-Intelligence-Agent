from _future_ import annotations

import uvicorn

from threatintel.config import load_config
from threatintel.web import create_app

cfg = load_config("threatintel.yaml")
app = create_app(cfg)

if _name_ == "_main_":
    uvicorn.run("web_app:app", host="127.0.0.1", port=8000, reload=False)
