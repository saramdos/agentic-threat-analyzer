from fastapi import FastAPI
from pydantic import BaseModel

from config_loader import load_config
from agents.coordinator import AgentCoordinator
from ica_integration.context_manager import ContextManager

app = FastAPI()


class AnalyzeRequest(BaseModel):
    mode: str = "full"


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/analyze")
def analyze(req: AnalyzeRequest):

    try:

        # Load config
        config = load_config("config.yaml")

        # Initialize context manager
        context_manager = ContextManager(config)

        # Initialize coordinator
        coordinator = AgentCoordinator(
            context_manager=context_manager,
            config=config
        )

        # Execute requested mode
        if req.mode == "full":
            result = coordinator.run_analysis()

        elif req.mode == "high-risk":
            result = coordinator.find_high_risk_paths()

        elif req.mode == "user":
            result = coordinator.analyze_user("U1")

        else:
            result = coordinator.run_analysis()

        return {
            "status": "success",
            "result": result
        }

    except Exception as e:

        return {
            "status": "error",
            "result": str(e)
        }