import os
import sys
from typing import Optional

# Ensure root is in PYTHONPATH
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..')))

from scripts.run_offline_inference import CyberSevInferencePipeline

_pipeline_instance: Optional[CyberSevInferencePipeline] = None

def get_inference_pipeline() -> CyberSevInferencePipeline:
    """
    Singleton Dependency Provider: Loads frozen ML model and vectorizers once on startup.
    """
    global _pipeline_instance
    if _pipeline_instance is None:
        print("[+] Initializing Singleton CyberSevInferencePipeline instance...")
        _pipeline_instance = CyberSevInferencePipeline()
    return _pipeline_instance
