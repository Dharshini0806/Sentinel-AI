# Sentinel AI
### Privacy-Preserving Federated Multi-Agent Platform for Cross-Bank Mule Account Detection

![Python](https://img.shields.io/badge/Python-3.11-blue)
![FastAPI](https://img.shields.io/badge/FastAPI-Backend-green)
![HTML5](https://img.shields.io/badge/HTML5-E34F26?logo=html5&logoColor=white)
![CSS3](https://img.shields.io/badge/CSS3-1572B6?logo=css3&logoColor=white)
![JavaScript](https://img.shields.io/badge/JavaScript-F7DF1E?logo=javascript&logoColor=black)
![License](https://img.shields.io/badge/License-MIT-orange)
![Status](https://img.shields.io/badge/Status-Hackathon%20Prototype-success)

---

## Overview

Sentinel AI is a privacy-preserving fraud intelligence platform designed to detect cross-bank mule account networks without exposing sensitive customer information.

Traditional fraud detection systems operate within a single financial institution, making it difficult to identify fraudsters who distribute transactions across multiple banks. Sentinel AI enables secure collaboration through federated intelligence while ensuring that raw customer data never leaves participating banks.

The platform combines multi-agent AI reasoning, explainable AI, graph-based relationship analysis, and privacy-preserving data sharing to assist investigators in identifying suspicious financial networks.

---

## Problem Statement

Financial fraud involving mule accounts has become increasingly sophisticated. Criminals spread transactions across multiple financial institutions, making individual bank investigations ineffective.

Current challenges include:

- Limited visibility across institutions
- Privacy regulations restricting customer data sharing
- Slow manual investigations
- Lack of explainable fraud reasoning
- Difficulty detecting coordinated mule networks

Sentinel AI addresses these challenges through collaborative AI-powered investigation while maintaining customer privacy.

---

# Key Features

- Federated cross-bank fraud intelligence
- Privacy-preserving collaboration
- Multi-agent AI investigation workflow
- Graph-based transaction analysis
- Explainable AI reasoning
- Risk scoring for suspicious accounts
- Interactive investigation dashboard
- REST API architecture
- Modular backend design

---

# System Architecture

```
                  ┌────────────────────┐
                  │   Bank A,BankB
                     Bank C            │
                  └────────┬───────────┘
                           │
                  Privacy-Preserving
                     Intelligence
                           │
                  ┌────────▼───────────┐
                  │    Sentinel AI     │
                  │ Multi-Agent Engine │
                  └────────┬───────────┘
                           │
        ┌──────────────────┼──────────────────┐
        │                  │                  │
 Decision Agent     Risk Agent        Explanation Agent
        │                  │                  │
        └──────────────────┼──────────────────┘
                           │
                  Investigation Dashboard
                           │
                    Fraud Investigator
```

---

# Technology Stack

## Backend

- Python
- FastAPI
- Pydantic

## Frontend

- JavaScript
- HTML
- CSS

## AI Components

- Multi-Agent Architecture
- Explainable AI
- Graph Reasoning
- Federated Intelligence

---

## 📂 Repository Structure

```text
Sentinel-AI
│
├── backend
│   ├── agents/
│   ├── __init__.py
│   ├── graph_engine.py
│   ├── models.py
│   ├── privacy_gateway.py
│   ├── server.py
│   ├── simulator.py
│   └── str_generator.py
│
├── docs
│   ├── screenshots/
│   │   ├── Dashboard.png
│   │   ├── case-history.png
│   │   ├── flow-graphs.png
│   │   ├── multi-agent-model.png
│   │   └── risk-score.png
│   │
│   ├── Sentinel AI Architectural Flow.png
│   └── sentinel_ai_workflow.png
│
├── frontend
│   ├── app.js
│   ├── index.html
│   └── styles.css
│
├── tests/
│
├── .gitignore
└── README.md
```
---

# Getting Started

## Clone Repository

```bash
git clone https://github.com/Dharshini0806/Sentinel-AI.git
cd Sentinel-AI
```

---

## Backend Setup

```bash
cd backend

python -m venv venv

source venv/bin/activate

pip install -r requirements.txt

uvicorn main:app --reload
```

---

## Frontend Setup

```bash
cd frontend

npm install

npm start
```

---

# Project Workflow

1. Transaction data is received.
2. Privacy-preserving features are extracted.
3. AI agents collaboratively analyze suspicious activity.
4. Graph relationships between accounts are constructed.
5. Risk scores are generated.
6. Explainable reasoning is produced.
7. Investigators receive actionable insights.

---

# Future Enhancements

- Real-time streaming analysis
- Federated Learning integration
- Graph Neural Networks
- LLM-assisted investigation reports
- Blockchain audit logging
- Production deployment on Kubernetes

---
## 🏗️ System Architecture

<p align="center">
  <img src="docs/Sentinel%20AI%20Architectural%20Flow.png" alt="Sentinel AI Architecture" width="950">
</p>

---

## 🔄 System Workflow

<p align="center">
  <img src="docs/sentinel_ai_workflow.png" alt="Sentinel AI Workflow" width="950">
</p>

---

# 📸 Application Screenshots

## Dashboard

<p align="center">
  <img src="docs/screenshots/Dashboard.png" alt="Dashboard" width="900">
</p>

---

## Risk Score Analysis

<p align="center">
  <img src="docs/screenshots/risk-score.png" alt="Risk Score" width="900">
</p>

---

## Multi-Agent Reasoning

<p align="center">
  <img src="docs/screenshots/multi-agent-model.png" alt="Multi-Agent Model" width="900">
</p>

---

## Flow Graph Analysis

<p align="center">
  <img src="docs/screenshots/flow-graphs.png" alt="Flow Graphs" width="900">
</p>

---

## Case History

<p align="center">
  <img src="docs/screenshots/case-history.png" alt="Case History" width="900">
</p>

---

# Team
**Tech Snippers**
 1.Dharshini K
 2.Nagasundhari A
 3.Priya P
 4.Hemalatha S


Hackathon Project

---

# License

This project is released under the MIT License.

---

# Acknowledgements

Built as a hackathon prototype exploring privacy-preserving AI techniques for secure financial fraud detection.
