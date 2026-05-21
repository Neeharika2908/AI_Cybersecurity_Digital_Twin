# AI Cybersecurity Digital Twin

> An end-to-end AI-powered cybersecurity simulation framework that models, detects, and responds to cyber threats using machine learning on a virtual network twin.

---

## 📁 Project Structure

```
AI_Cybersecurity_Digital_Twin/
│
├── datasets/               # Raw and processed network traffic datasets
├── preprocessing/          # Data loading, cleaning, feature engineering
├── models/                 # ML models: anomaly detection, threat classification
├── simulation/             # Attack scenario simulation engine
├── dashboard/              # Real-time Dash/Plotly monitoring dashboard
├── utils/                  # Logger, config loader, helpers
├── results/                # Saved models, reports, evaluation metrics
├── notebooks/              # Jupyter notebooks for EDA and experimentation
└── main.py                 # Main pipeline entry point
```

---

## 🚀 Features

- **Digital Twin Network Simulation** — Models realistic network topologies and traffic flows
- **Anomaly Detection** — Isolation Forest / Autoencoder-based unsupervised anomaly detection
- **Threat Classification** — Multi-class classifier for attack types (DDoS, SQLi, Brute Force, etc.)
- **Attack Simulation Engine** — Simulates real-world attack scenarios: MITM, ransomware, port scans
- **Live Dashboard** — Real-time threat monitoring with Plotly Dash
- **Modular Pipeline** — Train, simulate, or launch dashboard independently

---

## ⚙️ Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/AI_Cybersecurity_Digital_Twin.git
cd AI_Cybersecurity_Digital_Twin

# Create a virtual environment
python -m venv venv
source venv/bin/activate   # Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

---

## 🧪 Usage

```bash
# Run the full pipeline (train → simulate → dashboard)
python main.py --mode full --dataset datasets/network_traffic.csv

# Train models only
python main.py --mode train

# Run attack simulations only
python main.py --mode simulate

# Launch the monitoring dashboard only
python main.py --mode dashboard
```

---

## 📊 Dataset

Place your network traffic dataset (CSV format) inside the `datasets/` folder.

Recommended public datasets:
- [CICIDS 2017](https://www.unb.ca/cic/datasets/ids-2017.html)
- [NSL-KDD](https://www.unb.ca/cic/datasets/nsl.html)
- [UNSW-NB15](https://research.unsw.edu.au/projects/unsw-nb15-dataset)

---

## 🤖 Models

| Model | Algorithm | Purpose |
|---|---|---|
| Anomaly Detector | Isolation Forest | Detect unknown/zero-day anomalies |
| Threat Classifier | Random Forest / XGBoost | Classify attack type |
| Autoencoder | Deep Learning (Keras) | Reconstruction-based anomaly scoring |

---

## 📈 Results

After training, results are saved in `results/`:
- `anomaly_detector.pkl` — Trained anomaly detection model
- `threat_classifier.pkl` — Trained threat classifier
- `simulation_report.json` — Attack simulation results & metrics
- `evaluation_metrics.json` — Precision, Recall, F1-Score per class

---

## 🛡️ Attack Scenarios Simulated

- Port Scanning
- Brute Force / Dictionary Attack
- DDoS (Distributed Denial of Service)
- SQL Injection
- Man-in-the-Middle (MITM)
- Ransomware Communication Patterns
- Insider Threat Behavior

---

## 📓 Notebooks

Explore Jupyter notebooks in `notebooks/` for:
- Exploratory Data Analysis (EDA)
- Feature importance visualization
- Model performance comparison
- Attack scenario walkthroughs

---

## 🔧 Configuration

Edit `config.yaml` to customize:
- Model hyperparameters
- Simulation parameters
- Dataset paths
- Dashboard settings

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.

---

## 👤 Author

Built with ❤️ as part of an AI + Cybersecurity research initiative.
