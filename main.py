"""
AI Cybersecurity Digital Twin — Main Entry Point
=================================================
Orchestrates the full pipeline:
  1. Data loading & preprocessing
  2. Model training / loading
  3. Simulation of cyber-attack scenarios
  4. Dashboard launch
"""

import argparse
import logging
from preprocessing.data_loader import load_dataset, preprocess
from models.anomaly_detector import AnomalyDetector
from models.threat_classifier import ThreatClassifier
from simulation.attack_simulator import AttackSimulator
from utils.logger import setup_logger
from utils.config import load_config

logger = setup_logger(__name__)


def parse_args():
    parser = argparse.ArgumentParser(
        description="AI Cybersecurity Digital Twin Pipeline"
    )
    parser.add_argument(
        "--config", type=str, default="config.yaml",
        help="Path to configuration file"
    )
    parser.add_argument(
        "--mode", type=str,
        choices=["train", "simulate", "dashboard", "full"],
        default="full",
        help="Execution mode"
    )
    parser.add_argument(
        "--dataset", type=str, default="datasets/network_traffic.csv",
        help="Path to the dataset"
    )
    return parser.parse_args()


def run_training(config, dataset_path):
    logger.info("=== Phase 1: Data Loading & Preprocessing ===")
    raw_df = load_dataset(dataset_path)
    X_train, X_test, y_train, y_test = preprocess(raw_df, config)

    logger.info("=== Phase 2: Training Anomaly Detector ===")
    anomaly_model = AnomalyDetector(config)
    anomaly_model.train(X_train)
    anomaly_model.evaluate(X_test, y_test)
    anomaly_model.save("results/anomaly_detector.pkl")

    logger.info("=== Phase 3: Training Threat Classifier ===")
    threat_model = ThreatClassifier(config)
    threat_model.train(X_train, y_train)
    threat_model.evaluate(X_test, y_test)
    threat_model.save("results/threat_classifier.pkl")

    logger.info("Training complete. Models saved to results/")
    return anomaly_model, threat_model


def run_simulation(config):
    logger.info("=== Phase 4: Attack Simulation ===")
    simulator = AttackSimulator(config)
    simulator.run_all_scenarios()
    simulator.export_report("results/simulation_report.json")
    logger.info("Simulation complete. Report saved to results/")


def launch_dashboard():
    logger.info("=== Phase 5: Launching Dashboard ===")
    try:
        from dashboard.app import run_dashboard
        run_dashboard()
    except ImportError:
        logger.warning("Dashboard dependencies not installed. Run: pip install dash plotly")


def main():
    args = parse_args()
    config = load_config(args.config)

    logger.info("AI Cybersecurity Digital Twin — Starting")
    logger.info(f"Mode: {args.mode}")

    if args.mode in ("train", "full"):
        run_training(config, args.dataset)

    if args.mode in ("simulate", "full"):
        run_simulation(config)

    if args.mode in ("dashboard", "full"):
        launch_dashboard()

    logger.info("Pipeline finished successfully.")


if __name__ == "__main__":
    main()
