# SQL Server Deadlock Analyzer

A comprehensive skill for SQL Server deadlock capture, analysis, and resolution.

## Overview

This skill provides:
- **Deadlock Capture Methods**: Extended Events, Trace Flags, DMV queries
- **Analysis Scripts**: Python scripts for pattern analysis
- **Report Templates**: Structured deadlock analysis report format
- **Solution Guidelines**: Priority-ordered resolution strategies

## Installation

```bash
# Clone the repository
git clone https://github.com/galaxygx1983/sqlserver-deadlock-analyzer.git

# Copy to your Claude skills directory
cp -r sqlserver-deadlock-analyzer ~/.claude/skills/
```

## Usage

The skill automatically triggers when you mention:
- deadlock, 死锁
- lock contention, 锁争用
- blocking victim, 阻塞牺牲者
- SQL Server error 1205
- SQL Server performance issues related to locking

## Files

| Path | Purpose |
|------|---------|
| `SKILL.md` | Main skill documentation |
| `scripts/analyze_deadlock.py` | Basic deadlock statistics extraction |
| `scripts/deadlock_pattern.py` | Deep pattern analysis |
| `references/deadlock-guide.md` | Extended capture methods reference |
| `templates/deadlock-report.md` | Report template |

## Quick Start

1. **Capture**: Set up Extended Events session to record deadlocks
2. **Export**: Query deadlock XML and save to CSV
3. **Analyze**: Run Python scripts for pattern identification
4. **Report**: Use template for executive summary
5. **Resolve**: Apply priority-ordered solutions

## License

MIT License