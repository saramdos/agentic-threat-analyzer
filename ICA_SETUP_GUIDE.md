# 🚀 ICA Setup Guide - Agentic Threat Analyzer

## Complete Step-by-Step Setup Instructions for IBM watsonx Code Assistant (ICA)

This guide provides detailed instructions to set up and run the Agentic Threat Exposure Analyzer in ICA (Intelligent Coding Assistant) environment.

---

## 📋 Table of Contents

1. [Prerequisites](#prerequisites)
2. [Initial Setup](#initial-setup)
3. [ICA Context Studio Configuration](#ica-context-studio-configuration)
4. [Bob AI Integration](#bob-ai-integration)
5. [Project Installation](#project-installation)
6. [Configuration](#configuration)
7. [Running the Analyzer](#running-the-analyzer)
8. [Verification & Testing](#verification--testing)
9. [Troubleshooting](#troubleshooting)
10. [Advanced Configuration](#advanced-configuration)

---

## 1. Prerequisites

### Required Software
- **Python 3.8+** installed and accessible
- **Git** for version control
- **IBM watsonx Code Assistant (ICA)** access
- **Bob AI** interface (part of ICA)
- **Text editor** or IDE (VS Code recommended)

### Required Access
- ✅ ICA Context Studio access
- ✅ Bob AI API credentials (if using API mode)
- ✅ Permissions to create and manage ICA contexts

### System Requirements
- **OS:** Windows 10/11, macOS 10.15+, or Linux
- **RAM:** Minimum 4GB (8GB recommended)
- **Disk Space:** 500MB free space
- **Network:** Internet connection for ICA/Bob communication

---

## 2. Initial Setup

### Step 2.1: Clone or Download the Project

**Option A: Using Git**
```bash
# Clone the repository
git clone <repository-url>
cd agentic-threat-analyzer
```

**Option B: Manual Download**
1. Download the project ZIP file
2. Extract to your desired location
3. Open terminal/command prompt in the project directory

### Step 2.2: Verify Project Structure

Ensure you have the following structure:
```
agentic-threat-analyzer/
├── agents/
│   ├── __init__.py
│   ├── planning_agent.py
│   ├── reflection_agent.py
│   └── coordinator.py
├── ica_integration/
│   ├── __init__.py
│   ├── bob_interface.py
│   ├── context_manager.py
│   └── query_builder.py
├── data/
│   └── context.json
├── outputs/
│   ├── logs/
│   └── reports/
├── config.yaml
├── config_loader.py
├── main.py
└── requirements.txt
```

### Step 2.3: Create Python Virtual Environment

**Windows:**
```powershell
# Create virtual environment
python -m venv venv

# Activate virtual environment
.\venv\Scripts\activate
```

**macOS/Linux:**
```bash
# Create virtual environment
python3 -m venv venv

# Activate virtual environment
source venv/bin/activate
```

### Step 2.4: Install Python Dependencies

```bash
# Upgrade pip
pip install --upgrade pip

# Install required packages
pip install pyyaml requests python-dateutil

# Or if requirements.txt exists:
pip install -r requirements.txt
```

---

## 3. ICA Context Studio Configuration

### Step 3.1: Access ICA Context Studio

1. **Open ICA Interface**
   - Launch IBM watsonx Code Assistant
   - Navigate to **Context Studio** section
   - Or access via: `https://your-ica-instance/context-studio`

2. **Verify Access**
   - Ensure you can see the Context Studio dashboard
   - Check that you have permissions to create contexts

### Step 3.2: Create New Context

1. **Click "Create New Context"**
   - Context Name: `Threat Exposure Analyzer`
   - Description: `Security environment context for agentic threat analysis`
   - Type: `Security Analysis`

2. **Configure Context Settings**
   ```yaml
   Context Name: Threat Exposure Analyzer
   Context Type: Security
   Data Source: JSON File
   Update Frequency: Manual/Automatic
   ```

### Step 3.3: Upload Security Context Data

1. **Prepare Context File**
   - Use the provided `data/context.json` file
   - Or create your own following the schema below

2. **Upload to ICA Context Studio**
   - Click "Upload Data Source"
   - Select `data/context.json`
   - Verify data is parsed correctly
   - Click "Save Context"

**Context Data Schema:**
```json
{
  "users": [
    {
      "id": "U1",
      "name": "Alice",
      "role": "User",
      "department": "Finance",
      "privileges": "Standard"
    }
  ],
  "devices": [
    {
      "id": "D1",
      "name": "Laptop-Fin-01",
      "type": "Endpoint",
      "os": "Windows 10",
      "vulnerabilities": ["V1"]
    }
  ],
  "vulnerabilities": [
    {
      "id": "V1",
      "cve": "CVE-2023-1234",
      "type": "Privilege Escalation",
      "cvss": 8.8,
      "description": "Local privilege escalation vulnerability"
    }
  ],
  "access": [
    {
      "from": "U1",
      "to": "D1",
      "type": "login",
      "method": "password"
    }
  ],
  "assets": [
    {
      "id": "A1",
      "name": "Finance Database",
      "type": "Database",
      "criticality": "High",
      "data_classification": "Confidential"
    }
  ]
}
```

### Step 3.4: Verify Context Creation

1. **Test Context Query**
   - In ICA Context Studio, run a test query:
   ```
   Show all users in the environment
   ```
   - Expected: List of users from context.json

2. **Check Context Status**
   - Status should show: ✅ Active
   - Data should show: ✅ Loaded
   - Last Updated: Current timestamp

---

## 4. Bob AI Integration

### Step 4.1: Configure Bob Interface

**Option A: Using ICA Built-in Bob (Recommended)**

1. **Verify Bob Access**
   - Open ICA interface
   - Type: `@bob help`
   - Should receive Bob's help response

2. **Test Bob with Context**
   ```
   @bob Using the Threat Exposure Analyzer context, list all devices
   ```
   - Should return device list from your context

**Option B: Using Bob API (Advanced)**

1. **Get Bob API Credentials**
   - Navigate to ICA Settings → API Keys
   - Generate new API key for Bob
   - Copy the API endpoint and key

2. **Configure in config.yaml**
   ```yaml
   ica:
     bob_endpoint: "https://your-ica-instance/api/bob"
     bob_api_key: "your-api-key-here"
   ```

### Step 4.2: Test Bob Integration

Create a test script `test_bob.py`:
```python
from ica_integration.bob_interface import BobInterface
from config_loader import load_config

# Load config
config = load_config('config.yaml')

# Initialize Bob
bob = BobInterface(config)

# Test query
response = bob.query("List all users in the security context")
print(response)
```

Run the test:
```bash
python test_bob.py
```

Expected output: List of users from your context

---

## 5. Project Installation

### Step 5.1: Configure Project Settings

1. **Edit config.yaml**
   ```yaml
   # ICA Context Studio Configuration
   ica:
     context_name: "Threat Exposure Analyzer"
     context_file: "data/context.json"
     bob_endpoint: null  # Or your Bob API endpoint
     timeout: 30
     max_retries: 3
   
   # Analysis Configuration
   analysis:
     risk_threshold: 7.0
     max_path_length: 10
     include_low_risk: false
   
   # Agent Configuration
   agents:
     planning:
       enabled: true
       strategy: "comprehensive"
     
     execution:
       parallel: false
       max_workers: 3
       timeout_per_task: 300
     
     reflection:
       enabled: true
       iterations: 2
       min_confidence: 75
   
   # Reporting Configuration
   reporting:
     format: "markdown"
     output_dir: "outputs/reports"
     include_graphs: false
     include_raw_data: false
   
   # Logging Configuration
   logging:
     level: "INFO"
     file: "outputs/logs/agent.log"
     max_size_mb: 10
     backup_count: 5
     console_output: true
   ```

2. **Create Required Directories**
   ```bash
   # Windows PowerShell
   New-Item -ItemType Directory -Force -Path outputs/logs
   New-Item -ItemType Directory -Force -Path outputs/reports
   
   # macOS/Linux
   mkdir -p outputs/logs
   mkdir -p outputs/reports
   ```

### Step 5.2: Verify Installation

Run the verification script:
```bash
python -c "from config_loader import load_config; print('✓ Config loaded successfully')"
python -c "from ica_integration.context_manager import ContextManager; print('✓ Context manager imported')"
python -c "from agents.coordinator import AgentCoordinator; print('✓ Agent coordinator imported')"
```

All should print success messages.

---

## 6. Configuration

### Step 6.1: Environment-Specific Configuration

**For Development:**
```yaml
logging:
  level: "DEBUG"
  console_output: true

agents:
  reflection:
    iterations: 1  # Faster for testing
```

**For Production:**
```yaml
logging:
  level: "INFO"
  console_output: false

agents:
  reflection:
    iterations: 2  # More thorough
    min_confidence: 85
```

### Step 6.2: Context File Customization

Edit `data/context.json` to match your environment:

1. **Add Your Users**
   ```json
   {
     "id": "U_YOUR_ID",
     "name": "Your User Name",
     "role": "Admin/User",
     "department": "Your Department"
   }
   ```

2. **Add Your Devices**
   ```json
   {
     "id": "D_YOUR_ID",
     "name": "Your Device Name",
     "type": "Server/Endpoint/Network",
     "vulnerabilities": ["V1", "V2"]
   }
   ```

3. **Add Your Vulnerabilities**
   ```json
   {
     "id": "V_YOUR_ID",
     "cve": "CVE-YYYY-XXXX",
     "type": "RCE/Privilege Escalation/etc",
     "cvss": 7.5
   }
   ```

4. **Define Access Relationships**
   ```json
   {
     "from": "U_YOUR_ID",
     "to": "D_YOUR_ID",
     "type": "login/admin/network"
   }
   ```

### Step 6.3: Update ICA Context

After modifying `context.json`:

1. **Re-upload to ICA Context Studio**
   - Open Context Studio
   - Select "Threat Exposure Analyzer" context
   - Click "Update Data Source"
   - Upload modified `context.json`
   - Click "Save & Refresh"

2. **Verify Update**
   - Query Bob: `@bob Show all users`
   - Should reflect your changes

---

## 7. Running the Analyzer

### Step 7.1: First Run - Full Analysis

```bash
# Activate virtual environment (if not already active)
# Windows: .\venv\Scripts\activate
# macOS/Linux: source venv/bin/activate

# Run full analysis
python main.py --mode full
```

**Expected Output:**
```
╔═══════════════════════════════════════════════════════════════╗
║                                                               ║
║        🤖 AGENTIC THREAT EXPOSURE ANALYZER 🤖                ║
║                                                               ║
║     Autonomous Security Analysis with Bob + ICA Context       ║
║                                                               ║
╚═══════════════════════════════════════════════════════════════╝

✓ ICA context verified
✓ Agents initialized

🔍 Phase 1: Planning
   Planning agent is analyzing the environment...
   ✓ Analysis plan created with X tasks

⚙️  Phase 2: Execution
   Execution agent is analyzing attack paths...
   ✓ Found X attack paths
   ✓ Identified X high-risk paths

🤔 Phase 3: Reflection
   Reflection agent is validating findings...
   ✓ Confidence score: XX%

📊 Phase 4: Reporting

✅ Analysis complete!
   Report saved to: outputs/reports/threat_analysis_YYYYMMDD_HHMMSS.md
```

### Step 7.2: View Results

```bash
# Windows
type outputs\reports\threat_analysis_*.md | more

# macOS/Linux
cat outputs/reports/threat_analysis_*.md | less
```

### Step 7.3: Other Analysis Modes

**Analyze Specific User:**
```bash
python main.py --mode user --target Alice
```

**Find High-Risk Paths Only:**
```bash
python main.py --mode high-risk --threshold 8.0
```

**Analyze Specific Vulnerability:**
```bash
python main.py --mode vulnerability --target V1
```

**Continuous Monitoring:**
```bash
python main.py --mode continuous
# Press Ctrl+C to stop
```

### Step 7.4: Command Line Options

```bash
# Full help
python main.py --help

# Common options:
--mode full|user|high-risk|vulnerability|continuous
--target USER_ID|DEVICE_ID|VULN_ID
--threshold FLOAT (risk score threshold)
--config PATH (custom config file)
--output PATH (output directory)
--format markdown|json|html|pdf
--verbose (enable debug logging)
--no-reflection (disable reflection agent)
```

---

## 8. Verification & Testing

### Step 8.1: Verify ICA Context

```bash
# Test context loading
python -c "
from ica_integration.context_manager import ContextManager
from config_loader import load_config

config = load_config('config.yaml')
cm = ContextManager(config)
print('Context loaded:', cm.verify_context())
print('Users:', len(cm.get_users()))
print('Devices:', len(cm.get_devices()))
"
```

### Step 8.2: Test Bob Integration

```bash
# Test Bob queries
python -c "
from ica_integration.bob_interface import BobInterface
from config_loader import load_config

config = load_config('config.yaml')
bob = BobInterface(config)
response = bob.query('List all high-risk vulnerabilities')
print('Bob response:', response[:200])
"
```

### Step 8.3: Test Agent Functionality

```bash
# Test planning agent
python -c "
from agents.planning_agent import PlanningAgent
from ica_integration.context_manager import ContextManager
from config_loader import load_config

config = load_config('config.yaml')
cm = ContextManager(config)
agent = PlanningAgent(cm, config)
plan = agent.create_plan()
print('Plan created with', len(plan.tasks), 'tasks')
"
```

### Step 8.4: Run Test Suite (if available)

```bash
# Run all tests
python -m pytest tests/ -v

# Or run specific test
python -m pytest tests/test_agents.py -v
```

---

## 9. Troubleshooting

### Issue 1: ICA Context Not Found

**Symptoms:**
```
❌ Error: ICA context not configured
```

**Solutions:**
1. Verify context exists in ICA Context Studio
2. Check context name matches `config.yaml`
3. Ensure context is active and loaded
4. Re-upload `context.json` to ICA

**Verification:**
```bash
python -c "
from ica_integration.context_manager import ContextManager
from config_loader import load_config
cm = ContextManager(load_config('config.yaml'))
print('Context exists:', cm.verify_context())
"
```

### Issue 2: Bob Not Responding

**Symptoms:**
```
Error: Bob query failed
Timeout waiting for Bob response
```

**Solutions:**
1. Check ICA/Bob service status
2. Verify network connectivity
3. Check Bob API credentials (if using API mode)
4. Increase timeout in `config.yaml`:
   ```yaml
   ica:
     timeout: 60  # Increase from 30
   ```

**Test Bob:**
```bash
# In ICA interface
@bob help

# Should respond with help text
```

### Issue 3: Import Errors

**Symptoms:**
```
ModuleNotFoundError: No module named 'yaml'
```

**Solutions:**
```bash
# Reinstall dependencies
pip install --upgrade -r requirements.txt

# Or install specific package
pip install pyyaml
```

### Issue 4: Permission Errors

**Symptoms:**
```
PermissionError: [Errno 13] Permission denied: 'outputs/logs/agent.log'
```

**Solutions:**
```bash
# Windows
icacls outputs /grant Users:F /T

# macOS/Linux
chmod -R 755 outputs/
```

### Issue 5: No Attack Paths Found

**Symptoms:**
```
✓ Found 0 attack paths
```

**Solutions:**
1. Verify `context.json` has:
   - Users with access to devices
   - Devices with vulnerabilities
   - Access relationships defined
2. Check `access` array in context.json
3. Ensure vulnerabilities are assigned to devices
4. Lower risk threshold: `--threshold 5.0`

**Debug:**
```bash
python main.py --mode full --verbose
# Check logs for details
```

### Issue 6: Low Confidence Scores

**Symptoms:**
```
✓ Confidence score: 45%
```

**Solutions:**
1. Increase reflection iterations:
   ```yaml
   agents:
     reflection:
       iterations: 3
   ```
2. Improve context data quality
3. Add more detailed vulnerability information
4. Check for data inconsistencies

### Common Error Messages

| Error | Cause | Solution |
|-------|-------|----------|
| `Context file not found` | Missing context.json | Create/upload context.json |
| `Invalid YAML syntax` | config.yaml syntax error | Validate YAML syntax |
| `Bob timeout` | Network/service issue | Check connectivity, increase timeout |
| `No module named 'agents'` | Wrong directory | Run from project root |
| `Permission denied` | File permissions | Fix file/directory permissions |

---

## 10. Advanced Configuration

### Step 10.1: Custom Agent Configuration

**Modify Agent Behavior:**
```yaml
agents:
  planning:
    strategy: "focused"  # comprehensive, focused, quick
    max_tasks: 50
    
  execution:
    parallel: true  # Enable parallel execution
    max_workers: 5
    batch_size: 10
    
  reflection:
    iterations: 3
    min_confidence: 90
    validation_rules:
      - check_path_validity
      - verify_risk_scores
      - validate_recommendations
```

### Step 10.2: Custom Queries

Create custom query templates in `ica_integration/query_builder.py`:

```python
def custom_query_template(self, param):
    """Custom query for specific analysis"""
    return f"""
    Using the Threat Exposure Analyzer context:
    1. Find all {param}
    2. Analyze their security posture
    3. Identify potential risks
    """
```

### Step 10.3: Integration with External Tools

**SIEM Integration:**
```python
# In config.yaml
integrations:
  siem:
    enabled: true
    endpoint: "https://your-siem/api"
    api_key: "your-key"
```

**Ticketing System:**
```python
integrations:
  ticketing:
    enabled: true
    system: "jira"
    endpoint: "https://your-jira/api"
```

### Step 10.4: Performance Tuning

**For Large Environments:**
```yaml
analysis:
  max_path_length: 5  # Reduce for faster analysis
  include_low_risk: false
  
agents:
  execution:
    parallel: true
    max_workers: 10
    
advanced:
  cache_enabled: true
  cache_ttl: 600
```

**For Detailed Analysis:**
```yaml
analysis:
  max_path_length: 15
  include_low_risk: true
  
agents:
  reflection:
    iterations: 3
    min_confidence: 95
```

### Step 10.5: Custom Reporting

**Create Custom Report Template:**
```python
# In agents/coordinator.py
def generate_custom_report(self, results):
    """Generate custom format report"""
    template = """
    # Custom Security Report
    
    ## Executive Summary
    {executive_summary}
    
    ## Detailed Findings
    {findings}
    
    ## Recommendations
    {recommendations}
    """
    return template.format(**results)
```

---

## 📚 Additional Resources

### Documentation
- **Project Overview:** `PROJECT_OVERVIEW.md`
- **Configuration Reference:** `config.yaml` (with comments)
- **API Documentation:** Coming soon

### ICA Resources
- **ICA Documentation:** [IBM watsonx Code Assistant Docs](https://www.ibm.com/docs/en/watsonx-code-assistant)
- **Context Studio Guide:** ICA Context Studio documentation
- **Bob AI Guide:** Bob interface documentation

### Support
- **Logs:** Check `outputs/logs/agent.log` for detailed information
- **Debug Mode:** Run with `--verbose` flag
- **Test Mode:** Use small context.json for testing

---

## ✅ Quick Start Checklist

- [ ] Python 3.8+ installed
- [ ] ICA access verified
- [ ] Virtual environment created and activated
- [ ] Dependencies installed (`pip install -r requirements.txt`)
- [ ] ICA Context Studio accessed
- [ ] "Threat Exposure Analyzer" context created
- [ ] `data/context.json` uploaded to ICA
- [ ] Bob AI tested and responding
- [ ] `config.yaml` configured
- [ ] Output directories created
- [ ] First analysis run successful (`python main.py --mode full`)
- [ ] Report generated and reviewed

---

## 🎯 Next Steps

After successful setup:

1. **Customize Context Data**
   - Add your actual users, devices, and vulnerabilities
   - Update access relationships
   - Define critical assets

2. **Run Different Analysis Modes**
   - Test user-specific analysis
   - Try high-risk path detection
   - Experiment with vulnerability analysis

3. **Configure Continuous Monitoring**
   - Set up scheduled runs
   - Configure alerting
   - Integrate with your security tools

4. **Optimize Configuration**
   - Tune agent parameters
   - Adjust risk thresholds
   - Customize reporting format

---

## 📞 Getting Help

If you encounter issues:

1. **Check Logs:** `outputs/logs/agent.log`
2. **Run in Verbose Mode:** `python main.py --mode full --verbose`
3. **Verify Setup:** Follow verification steps in Section 8
4. **Review Troubleshooting:** See Section 9 for common issues

---

**Setup Complete! 🎉**

You're now ready to use the Agentic Threat Exposure Analyzer with ICA.

Run your first analysis:
```bash
python main.py --mode full
```

---

*Made with ❤️ using Bob and ICA Context Studio*