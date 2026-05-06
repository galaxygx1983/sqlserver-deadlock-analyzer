---
name: sqlserver-deadlock-analyzer
description: Use when analyzing SQL Server deadlocks, deadlock graphs, blocking chains, or when user mentions deadlock detection, resolution, or prevention. Triggers on terms like deadlock, lock contention, blocking victim, lock timeout, 1205 error, or SQL Server performance issues related to locking. Use this skill whenever the user asks about database deadlocks, transaction blocking, or lock wait analysis, even if they don't explicitly ask for 'deadlock analysis'. 所有分析报告必须使用简体中文编写，必须对每一个死锁进行详细分析并归类。
---

# SQL Server 死锁分析器

## 概述

SQL Server 死锁捕获、分析和解决的综合工具包。提供从扩展事件提取死锁信息、批量分析模式、生成可操作报告的方法。

**重要说明:** 所有分析报告必须使用简体中文编写，必须对每一个死锁进行详细分析（可按类型归类）。

## When to Use

- SQL Server deadlock investigation
- Lock contention analysis
- Performance troubleshooting related to blocking
- Deadlock pattern identification
- Root cause analysis for transaction failures (error 1205)
- Analyzing CSV exports of deadlock data

## Workflow

```dot
digraph deadlock_workflow {
    rankdir=TB;

    "Capture Deadlock Data" [shape=parallelogram];
    "Export to CSV" [shape=box];
    "Run Analysis Scripts" [shape=box];
    "Identify Patterns" [shape=diamond];
    "Generate Report" [shape=box];
    "Apply Solutions" [shape=box];

    "Capture Deadlock Data" -> "Export to CSV";
    "Export to CSV" -> "Run Analysis Scripts";
    "Run Analysis Scripts" -> "Identify Patterns";
    "Identify Patterns" -> "Generate Report";
    "Generate Report" -> "Apply Solutions";
}
```

## Part 1: Deadlock Capture Methods

### Method 1: Extended Events (Recommended)

#### System Health Session (Default)

SQL Server 2012+ automatically logs deadlocks. Query directly:

```sql
SELECT
    XEvent.value('(event/@timestamp)[1]', 'datetime2') AS deadlock_time,
    XEvent.query('(event/data[@name="xml_report"]/value/deadlock)[1]') AS deadlock_graph
FROM (
    SELECT CAST(event_data AS XML) AS XEvent
    FROM sys.fn_xe_file_target_read_file('system_health*.xel', NULL, NULL, NULL)
) AS event_file
WHERE XEvent.value('(event/@name)[1]', 'varchar(50)') = 'xml_deadlock_report'
ORDER BY deadlock_time DESC;
```

#### Custom Deadlock Monitor (Production Recommended)

```sql
-- Create dedicated session
CREATE EVENT SESSION Deadlock_Monitor ON SERVER
ADD EVENT sqlserver.xml_deadlock_report(
    ACTION(sqlserver.sql_text, sqlserver.database_name, sqlserver.session_id)
)
ADD TARGET package0.event_file(SET filename=N'D:\Deadlocks\Deadlock_Monitor.xel', max_file_size=10)
WITH (STARTUP_STATE=ON);

ALTER EVENT SESSION Deadlock_Monitor ON SERVER STATE=START;
```

### Method 2: Trace Flags (Error Log)

```sql
-- Enable deadlock logging (1222 = detailed, 1204 = basic)
DBCC TRACEON(1222, -1);  -- Temporary
-- Or permanent via startup parameters
```

### Method 3: DMV Queries

```sql
-- Current blocking
SELECT
    t1.resource_type,
    DB_NAME(t1.resource_database_id) AS database_name,
    t1.request_session_id,
    t2.wait_type,
    t2.wait_time,
    t2.blocking_session_id
FROM sys.dm_tran_locks t1
JOIN sys.dm_exec_requests t2 ON t1.request_session_id = t2.session_id
WHERE t2.blocking_session_id > 0;
```

## Part 2: Analysis Scripts

Use the bundled scripts in `scripts/` directory:

### scripts/analyze_deadlock.py

死锁统计分析脚本（简体中文输出）：
- 死锁类型分类（读写冲突、写写冲突、跨表死锁、索引竞争）
- 事务类型分布（SELECT, MERGE, UPDATE, DELETE）
- 锁模式分布（S, X, IX, U）
- 受影响的表和索引
- 客户端应用程序来源
- 等待资源类型（RID, KEY, PAGE, OBJECT）
- **每个死锁详细分析（自动归类）**
- 支持**文本**和**Markdown**两种输出格式

**使用方法:**
```bash
# 基本统计（文本格式）
python scripts/analyze_deadlock.py deadlock_records.csv

# 显示每个死锁详细分析
python scripts/analyze_deadlock.py deadlock_records.csv --detail

# 限制详细分析显示数量
python scripts/analyze_deadlock.py deadlock_records.csv -d --limit 30

# 输出到文本文件
python scripts/analyze_deadlock.py deadlock_records.csv -d -o report.txt

# 生成 Markdown 格式报告（推荐）
python scripts/analyze_deadlock.py deadlock_records.csv --format markdown -o report.md
```

### scripts/deadlock_pattern.py

死锁模式深度分析脚本（简体中文输出）：
- 操作组合分析（SELECT+MERGE, SELECT+UPDATE等）
- 时间分布（按小时、按日期）
- 受害进程分析
- 索引竞争分析
- 客户端冲突配对
- 等待时间统计（P95, P99）
- 死锁链详细分析
- 支持**文本**和**Markdown**两种输出格式

**使用方法:**
```bash
# 基本模式分析（文本格式）
python scripts/deadlock_pattern.py deadlock_records.csv

# 显示死锁链详细分析
python scripts/deadlock_pattern.py deadlock_records.csv --chain

# 输出到文本文件
python scripts/deadlock_pattern.py deadlock_records.csv -c -o pattern_report.txt

# 生成 Markdown 格式报告（推荐）
python scripts/deadlock_pattern.py deadlock_records.csv --format markdown -o pattern_report.md
```

### Input Format

CSV files should have format: `timestamp,"<deadlock>...</deadlock>"`

Example:
```
2026-03-31 03:09:12.123,"<deadlock>...</deadlock>"
```

## Part 3: Report Generation

Use `templates/deadlock-report.md` as the report template. Key sections:

1. **Executive Summary** - Total deadlocks, time range, primary pattern
2. **Statistics** - Distribution tables and charts
3. **Root Cause Analysis** - Deadlock chain diagram, code location
4. **Solutions** - Priority-ordered recommendations
5. **Monitoring Recommendations** - Alert thresholds, metrics

## Part 4: Solution Priority Matrix

| Priority | Solution | Impact | Effort | Use Case |
|----------|----------|--------|--------|----------|
| 1 | NOLOCK hint | High | Low | Read queries tolerating dirty reads |
| 2 | Read Committed Snapshot | High | Medium | Database-level solution |
| 3 | Covering index | High | Medium | Eliminate key lookups |
| 4 | Retry logic | Medium | Low | Application resilience |
| 5 | Batch size reduction | Medium | Medium | Large MERGE/UPDATE operations |

### Quick Fixes

```sql
-- NOLOCK for read queries (immediate effect)
SELECT ... FROM table WITH (NOLOCK) WHERE ...;

-- Enable RCSI (requires exclusive access)
ALTER DATABASE [dbname] SET READ_COMMITTED_SNAPSHOT ON;

-- Covering index (eliminate lookups)
CREATE NONCLUSTERED INDEX IX_table_covering
ON table (key_column)
INCLUDE (all_selected_columns);
```

## Part 5: Monitoring Setup

### Alert Thresholds

| Metric | Warning | Critical |
|--------|---------|----------|
| Deadlocks/hour | > 5 | > 10 |
| Wait time (avg) | > 2s | > 5s |
| Blocking sessions | > 5 | > 10 |

## Common Mistakes

| Mistake | Correct Approach |
|---------|------------------|
| Ignoring index contention | Always check KEY locks vs RID locks |
| Only analyzing single deadlock | Look for patterns across many incidents |
| Overlooking client conflicts | Track which applications deadlock together |
| Missing time patterns | Analyze by hour to find peak contention |
| Generic solutions | Match solution to specific deadlock pattern |

## Files

| Path | Purpose |
|------|---------|
| scripts/analyze_deadlock.py | 基础死锁统计分析（支持文本和Markdown输出） |
| scripts/deadlock_pattern.py | 深度模式分析（支持文本和Markdown输出） |
| references/deadlock-guide.md | 扩展捕获方法参考 |
| templates/deadlock-report.md | 报告模板 |

## Quick Start

1. **Capture**: Set up Extended Events session
2. **Export**: Query deadlock XML and save to CSV
3. **Analyze**: Run Python scripts for pattern identification
4. **Report**: Use template for executive summary
5. **Resolve**: Apply priority-ordered solutions