# 🚀 Quick Start Guide - Agentic Threat Exposure Analyzer

Get up and running in 5 minutes!

## Prerequisites

- Python 3.8 or higher
- IBM watsonx Code Assistant (ICA) with Context Studio access
- Bob AI assistant configured

## Installation

### Step 1: Install Dependencies

```bash
cd agentic-threat-analyzer
pip install -r requirements.txt
```

### Step 2: Verify Installation

```bash
python -c "import yaml; print('Dependencies installed successfully!')"
```

## Configuration

### Step 3: Review Configuration

The default configuration in `config.yaml` is ready to use. Key settings:

```yaml
ica:
  context_name: "Threat Exposure Analyzer"
  context_file: "data/context.json"

analysis:
  risk_threshold: 7.0  # High-risk threshold
```

### Step 4: Verify Context Data

Check that `data/context.json` exists and contains your security environment data.

```bash
# Windows
type data\context.json

# Linux/Mac
cat data/context.json
```

## Running Your First Analysis

### Option 1: Full Analysis (Recommended)

```bash
python main.py --mode full
```

This will:
1. ✅ Plan the analysis strategy
2. ✅ Execute threat analysis
3. ✅ Reflect and validate results
4. ✅ Generate comprehensive report

**Expected output:**
```
🤖 AGENTIC THREAT EXPOSURE ANALYZER 🤖

✓ ICA context verified
✓ Agents initialized

🔍 Phase 1: Planning
   ✓ Analysis plan created with 6 tasks

⚙️  Phase 2: Execution
   ✓ Found 6 attack paths
   ✓ Identified 3 high-risk paths

🤔 Phase 3: Reflection
   ✓ Confidence score: 95%

📊 Phase 4: Reporting

✅ Analysis complete!
   Report saved to: outputs/reports/threat_analysis_20260506_203000.md
```

### Option 2: Quick Analysis (Specific User)

```bash
python main.py --mode user --target Alice
```

Analyzes attack paths for a specific user.

### Option 3: High-Risk Paths Only

```bash
python main.py --mode high-risk --threshold 8.0
```

Finds only paths with risk score ≥ 8.0.

## Understanding the Results

### Report Location

Reports are saved in: `outputs/reports/`

### Sample Report Structure

```markdown
# 🤖 Agentic Threat Exposure Analysis Report

## 📊 ENVIRONMENT SUMMARY
- Users: 5 (3 low-privilege)
- Devices: 7 (2 critical)
- Vulnerabilities: 3

## 🚨 ATTACK PATHS DISCOVERED
Total Paths: 6
Highest Risk: Charlie → Domain-Controller (Score: 16.0)

## 🎯 TOP RECOMMENDATIONS
1. [CRITICAL] Patch Jump-Server RCE vulnerability (V3)
2. [HIGH] Remove D1 → U2 shared access
3. [MEDIUM] Implement MFA for privileged users
```

## Common Commands

### View Help

```bash
python main.py --help
```

### Verbose Output

```bash
python main.py --mode full --verbose
```

### Different Report Format

```bash
python main.py --mode full --format json
```

### Disable Reflection (Faster)

```bash
python main.py --mode full --no-reflection
```

## Next Steps

### 1. Integrate with ICA Context Studio

If you haven't already, set up your ICA context:

```bash
# Follow the ICA setup guide
# See: docs/ICA_SETUP.md
```

### 2. Customize Configuration

Edit `config.yaml` to adjust:
- Risk thresholds
- Agent behavior
- Report formats
- Logging levels

### 3. Run Continuous Monitoring

```bash
python main.py --mode continuous
```

Runs analysis every hour and alerts on new high-risk paths.

### 4. Explore Advanced Features

- **User Analysis**: `python main.py --mode user --target U1`
- **Vulnerability Impact**: `python main.py --mode vulnerability --target V3`
- **Custom Queries**: Edit agents to add custom analysis logic

## Troubleshooting

### Issue: "Context file not found"

**Solution:**
```bash
# Verify file exists
ls data/context.json

# If missing, copy from template
cp data/context.json.template data/context.json
```

### Issue: "Import errors"

**Solution:**
```bash
# Reinstall dependencies
pip install -r requirements.txt --force-reinstall
```

### Issue: "Bob interface test failed"

**Solution:**
This is normal if Bob endpoint is not configured. The system will use fallback mode with simulated responses.

To configure Bob:
1. Edit `config.yaml`
2. Set `ica.bob_endpoint` to your Bob API URL

### Issue: "No attack paths found"

**Solution:**
Check your `data/context.json`:
- Ensure users have role "User"
- Ensure devices have type "CriticalServer"
- Verify access relationships exist

## Example Workflow

```bash
# 1. Full analysis
python main.py --mode full

# 2. Review report
cat outputs/reports/threat_analysis_*.md

# 3. Analyze specific high-risk user
python main.py --mode user --target Charlie

# 4. Check vulnerability impact
python main.py --mode vulnerability --target V3

# 5. Get recommendations
python main.py --mode full --format markdown > remediation_plan.md
```

## Performance Tips

1. **Disable reflection for faster results:**
   ```bash
   python main.py --mode full --no-reflection
   ```

2. **Use focused analysis for specific targets:**
   ```bash
   python main.py --mode user --target Alice
   ```

3. **Adjust logging level:**
   Edit `config.yaml` → `logging.level: "WARNING"`

## Getting Help

- **Documentation**: See `README.md` for full documentation
- **Examples**: Check `examples/` directory
- **Logs**: Review `outputs/logs/agent.log` for detailed information
- **Issues**: Check troubleshooting section above

## Success Checklist

- [ ] Dependencies installed
- [ ] Configuration reviewed
- [ ] Context data verified
- [ ] First analysis completed
- [ ] Report generated and reviewed
- [ ] Ready to customize for your environment

---

**🎉 Congratulations! Your agentic threat analyzer is running!**

Next: Customize the analysis for your specific security environment.