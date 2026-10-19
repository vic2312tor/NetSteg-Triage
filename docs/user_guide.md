# NetSteg-Triage: Analyst User Guide (WS6)

`NetSteg-Triage` is a network steganalysis framework designed to extract carved PNG artifacts from packet captures (PCAPs), validate structural integrity, evaluate steganographic suspicion across multiple detection layers, and generate prioritized triage dashboards.

---

## 1. Environment Setup

Clone the repository and install project dependencies:

```bash
git clone [https://github.com/vic2312tor/NetSteg-Triage.git](https://github.com/vic2312tor/NetSteg-Triage.git)
cd NetSteg-Triage

# Create and activate virtual environment
python -m venv venv
# On Windows:
venv\Scripts\activate
# On Linux/macOS:
source venv/bin/activate

# Install dependencies and local package
pip install -e .
pip install -r requirements.txt