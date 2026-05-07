# 🔐 PassCrack Analyzer

A modern, high-performance **Password Strength & Attack Simulation Dashboard**. This tool provides deep insights into password security by calculating entropy, simulating real-world attacks (Dictionary & Brute-Force), and visualizing cracking time estimations.

![Python](https://img.shields.io/badge/Python-3.8+-blue?style=for-the-badge&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-2.0+-black?style=for-the-badge&logo=flask&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)

## 🚀 Features

- **Real-time Entropy Analysis**: Calculates bits of entropy based on charset complexity.
- **Attack Simulation**:
  - 📖 **Dictionary Attack**: Checks against common password lists.
  - ⚡ **Brute-Force Simulation**: Estimates time to crack using modern hardware benchmarks.
- **Interactive Dashboard**: Premium UI built with CSS Glassmorphism and Outfit typography.
- **Visual Analytics**: Generates dynamic graphs showing the relationship between password length and cracking time across different character sets.
- **Actionable Feedback**: Provides specific suggestions to improve password strength.

## 🛠️ Installation

1. **Clone the repository**:
   ```bash
   git clone https://github.com/YOUR_USERNAME/pass-analyzer.git
   cd pass-analyzer
   ```

2. **Create a virtual environment (Optional but recommended)**:
   ```bash
   python -m venv venv
   source venv/bin/scripts/activate  # On Windows: venv\Scripts\activate
   ```

3. **Install dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

## 💻 Usage

Run the Flask application:
```bash
python web_app.py
```
Open your browser and navigate to `http://localhost:5000`.

## 📊 Performance Visualization
The tool uses `matplotlib` to generate logarithmic scale graphs, helping users understand why length and character variety are critical for security.

## 🛡️ Disclaimer
This tool is for **educational and research purposes only**. Never use it to test or store real passwords in insecure environments.

---
Built with ❤️ for Cyber Security Education.
