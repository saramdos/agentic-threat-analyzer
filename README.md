# 🤖 Agentic Threat Exposure Analyzer

An intelligent, autonomous security analysis system that uses Bob + ICA Context to identify attack paths from low-privilege users to critical systems and provides actionable remediation recommendations.

## 🎯 What This Does

This agentic system:
1. **Autonomously analyzes** your security environment using ICA Context
2. **Identifies attack paths** from low-privilege users to critical systems
3. **Calculates risk scores** based on vulnerability severity and path complexity
4. **Recommends prioritized mitigations** to break attack chains
5. **Operates continuously** to monitor and adapt to environment changes

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                    Agentic Threat Analyzer                      │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  ┌──────────────┐      ┌──────────────┐      ┌──────────────┐ │
│  │   Planning   │─────→│  Execution   │─────→│  Reflection  │ │
│  │    Agent     │      │    Agent     │      │    Agent     │ │
│  └──────────────┘      └──────────────┘      └──────────────┘ │
│         │                      │                      │         │
│         └──────────────────────┼──────────────────────┘         │
│                                │                                │
│                    ┌───────────▼───────────┐                   │
│                    │   ICA Context Studio  │                   │
│                    │  (Security Data)      │                   │
│                    └───────────────────────┘                   │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

## 🚀 Quick Start

### Prerequisites
- Python 3.8+
- IBM watsonx Code Assistant (ICA) with Context Studio access
- Bob AI assistant configured

### Installation

```bash
# Clone or navigate to project
cd agentic-threat-analyzer

# Install dependencies
pip install -r requirements.txt

# Configure ICA context
python setup_ica_context.py

# Run the agent
python main.py
```

## 📁 Project Structure

```
agentic-threat-analyzer/
├── agents/
│   ├── planning_agent.py      # Plans analysis strategy
│   ├── execution_agent.py     # Executes analysis tasks
│   ├── reflection_agent.py    # Reviews and improves results
│   └── coordinator.py         # Orchestrates agent workflow
├── ica_integration/
│   ├── context_manager.py     # Manages ICA context
│   ├── bob_interface.py       # Interfaces with Bob
│   └── query_builder.py       # Builds ICA queries
├── analyzers/
│   ├── path_finder.py         # Finds attack paths
│   ├── risk_calculator.py     # Calculates risk scores
│   └── recommender.py         # Generates recommendations
├── data/
│   ├── context.json           # Security environment data
│   └── ica-context-config.json # ICA configuration
├── outputs/
│   ├── reports/               # Generated reports
│   └── logs/                  # Agent logs
├── tests/
│   └── test_agents.py         # Unit tests
├── config.yaml                # Configuration
├── main.py                    # Entry point
├── requirements.txt           # Dependencies
└── README.md                  # This file
```

## 🤖 Agent System

### Planning Agent
- Analyzes the security environment
- Identifies analysis objectives
- Creates execution plan
- Prioritizes tasks

### Execution Agent
- Queries ICA context via Bob
- Finds attack paths
- Calculates risk scores
- Generates initial recommendations

### Reflection Agent
- Reviews analysis results
- Validates findings
- Improves recommendations
- Identifies gaps

### Coordinator
- Orchestrates agent workflow
- Manages agent communication
- Handles errors and retries
- Produces final reports

## 🎯 Key Features

### 1. Autonomous Analysis
- Runs continuously or on-demand
- Self-correcting through reflection
- Adapts to environment changes

### 2. Attack Path Discovery
- Identifies all paths from low-privilege users to critical systems
- Traces lateral movement opportunities
- Maps privilege escalation chains

### 3. Risk Scoring
- CVSS-based vulnerability scoring
- Path complexity analysis
- Impact assessment

### 4. Intelligent Recommendations
- Prioritized remediation plans
- Cost-benefit analysis
- Implementation timelines
- Impact predictions

### 5. ICA Integration
- Seamless Bob + ICA Context integration
- Natural language queries
- Structured data analysis

## 📊 Example Usage

### Basic Analysis
```python
from agents.coordinator import AgentCoordinator

# Initialize coordinator
coordinator = AgentCoordinator()

# Run full analysis
results = coordinator.run_analysis()

# Get report
report = coordinator.generate_report()
print(report)
```

### Custom Analysis
```python
# Analyze specific user
results = coordinator.analyze_user("Alice")

# Find highest risk paths
high_risk = coordinator.find_high_risk_paths(threshold=8.0)

# Get recommendations for specific vulnerability
recommendations = coordinator.recommend_for_vulnerability("V3")
```

## 🔧 Configuration

Edit `config.yaml`:

```yaml
ica:
  context_name: "Threat Exposure Analyzer"
  bob_endpoint: "your-bob-endpoint"
  
analysis:
  risk_threshold: 7.0
  max_path_length: 5
  
agents:
  planning:
    enabled: true
    strategy: "comprehensive"
  execution:
    parallel: true
    max_workers: 3
  reflection:
    enabled: true
    iterations: 2

reporting:
  format: "markdown"
  output_dir: "outputs/reports"
  include_graphs: true
```

## 📈 Sample Output

```
🤖 Agentic Threat Exposure Analysis Report
Generated: 2026-05-06 20:35:00

📊 ENVIRONMENT SUMMARY
- Users: 5 (3 low-privilege, 2 privileged)
- Devices: 7 (2 critical servers)
- Vulnerabilities: 3 (1 critical, 1 high, 1 medium)

🚨 ATTACK PATHS DISCOVERED: 6
Highest Risk: Charlie → Domain-Controller (Score: 16.0)

🎯 TOP RECOMMENDATIONS:
1. [CRITICAL] Patch Jump-Server RCE (V3) - Eliminates 3 paths
2. [HIGH] Remove D1→U2 shared access - Eliminates 2 paths
3. [MEDIUM] Implement JIT access for David - Hardens 3 paths

💡 AGENT INSIGHTS:
- Planning Agent: Identified 3 critical attack vectors
- Execution Agent: Analyzed 6 complete attack paths
- Reflection Agent: Validated all findings, suggested 2 additional controls

✅ CONFIDENCE SCORE: 95%
```

## 🧪 Testing

```bash
# Run all tests
python -m pytest tests/

# Run specific test
python -m pytest tests/test_agents.py -v

# Test ICA integration
python tests/test_ica_integration.py
```

## 🔐 Security Considerations

- ICA credentials stored securely
- Sensitive data encrypted at rest
- Audit logs for all agent actions
- Role-based access control

## 📚 Documentation

- [Agent Architecture](docs/AGENT_ARCHITECTURE.md)
- [ICA Integration Guide](docs/ICA_INTEGRATION.md)
- [API Reference](docs/API_REFERENCE.md)
- [Troubleshooting](docs/TROUBLESHOOTING.md)

## 🤝 Contributing

1. Fork the repository
2. Create feature branch
3. Add tests for new features
4. Submit pull request

## 📝 License

MIT License - See LICENSE file

## 🆘 Support

- Issues: GitHub Issues
- Documentation: `/docs`
- Email: security-team@example.com

## 🎓 Learn More

- [IBM watsonx Code Assistant](https://www.ibm.com/products/watsonx-code-assistant)
- [Agentic AI Systems](docs/AGENTIC_AI.md)
- [Threat Modeling](docs/THREAT_MODELING.md)

---

**Built with ❤️ using Bob + ICA Context**