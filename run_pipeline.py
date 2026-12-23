"""Run the complete offline CloudTrail Sentinel pipeline in one command.

Executes in order:
  1. Generate synthetic dataset + demonstration samples
  2. Validate CloudTrail JSON schema and labels
  3. Prepare chronological train/validation/test splits + dataset report
  4. Train Heuristic threshold, Isolation Forest, and Random Forest
  5. Evaluate all three methods on the untouched test split
"""

from __future__ import annotations

from src.evaluate import main as evaluate_main
from src.generate_data import main as generate_main
from src.prepare_data import main as prepare_main
from src.train_models import main as train_main
from src.validate_data import main as validate_main


def main() -> None:
    print("=== Step 1/5: Generating Synthetic CloudTrail Data ===")
    generate_main()
    print("\n=== Step 2/5: Validating CloudTrail Schema & Labels ===")
    validate_main()
    print("\n=== Step 3/5: Preparing Chronological Splits & Dataset Report ===")
    prepare_main()
    print("\n=== Step 4/5: Training Models & Tuning Thresholds ===")
    train_main()
    print("\n=== Step 5/5: Evaluating Models on Untouched Test Split ===")
    evaluate_main()
    print("\nPipeline finished successfully.")


if __name__ == "__main__":
    main()
