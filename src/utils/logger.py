import logging
from pathlib import Path
from datetime import datetime

def setup_logger():

    log_dir = Path("artifacts/logs")
    log_dir.mkdir(parents=True, exist_ok=True)

    log_file = log_dir / f"training_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
    

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
        handlers=[
            logging.FileHandler(log_file),
            logging.StreamHandler()
        ]
    )

    return logging.getLogger("InsiderThreatPipeline")