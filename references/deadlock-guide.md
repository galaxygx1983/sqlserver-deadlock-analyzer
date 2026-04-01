# SQL Server Deadlock Capture Reference Guide

## Table of Contents

1. [Extended Events (Recommended)](#1-extended-events-recommended)
2. [Trace Flags (Error Log)](#2-trace-flags-error-log)
3. [DMV Queries](#3-dmv-queries)
4. [SQL Profiler (Legacy)](#4-sql-profiler-legacy)
5. [Export to CSV](#5-export-to-csv)

---

## 1. Extended Events (Recommended)

### System Health Session (Default)

SQL Server 2012+ automatically logs deadlocks to the `system_health` session:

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

**Viewing deadlock graph:**
1. Click on the `deadlock_graph` column
2. Right-click → "View Deadlock Graph" for visual representation

### Custom Deadlock Monitor Session

Create a dedicated session for production environments:

```sql
-- Create the session
CREATE EVENT SESSION Deadlock_Monitor ON SERVER
ADD EVENT sqlserver.xml_deadlock_report(
    ACTION(
        sqlserver.sql_text,
        sqlserver.database_name,
        sqlserver.session_id,
        sqlserver.client_app_name,
        sqlserver.client_hostname,
        sqlserver.username
    )
)
ADD TARGET package0.event_file(
    SET filename = N'D:\Deadlocks\Deadlock_Monitor.xel',
        max_file_size = 10,  -- MB
        max_rollover_files = 5
)
WITH (
    STARTUP_STATE = ON,  -- Auto-start on server restart
    TRACK_CAUSALITY = ON,
    MAX_MEMORY = 4096 KB
);

-- Start the session
ALTER EVENT SESSION Deadlock_Monitor ON SERVER STATE = START;

-- Verify it's running
SELECT * FROM sys.dm_xe_sessions WHERE name = 'Deadlock_Monitor';
```

### Query Custom Session

```sql
SELECT
    DATEADD(HOUR, 8, XEvent.value('(event/@timestamp)[1]', 'datetime2')) AS beijing_time,
    XEvent.value('(event/action[@name="database_name"]/value)[1]', 'nvarchar(128)') AS database_name,
    XEvent.value('(event/action[@name="client_app_name"]/value)[1]', 'nvarchar(256)') AS client_app,
    XEvent.query('(event/data[@name="xml_report"]/value/deadlock)[1]') AS deadlock_graph
FROM (
    SELECT CAST(event_data AS XML) AS XEvent
    FROM sys.fn_xe_file_target_read_file('D:\Deadlocks\Deadlock_Monitor*.xel', NULL, NULL, NULL)
) AS event_file
WHERE XEvent.value('(event/@name)[1]', 'varchar(50)') = 'xml_deadlock_report'
ORDER BY beijing_time DESC;
```

---

## 2. Trace Flags (Error Log)

### Enable Deadlock Logging

**Temporary (lost on restart):**
```sql
-- Enable detailed deadlock logging
DBCC TRACEON(1222, -1);  -- -1 = global scope

-- View in error log
EXEC sp_readerrorlog;
```

**Permanent (requires restart):**
```sql
-- Method 1: sp_configure
EXEC sp_configure 'show advanced options', 1;
RECONFIGURE;
-- Add to startup parameters in SQL Server Configuration Manager

-- Method 2: Registry (be careful)
-- HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Microsoft SQL Server\MSSQL15.MSSQLSERVER\MSSQLServer\Parameters
-- Add new string value: SQLArgN = -T1222
```

### Trace Flag Descriptions

| Flag | Output Format | Use Case |
|------|---------------|----------|
| 1204 | Basic text | Simple deadlock info |
| 1222 | Detailed XML | Full deadlock graph (recommended) |

### Disable Trace Flags

```sql
DBCC TRACEOFF(1222, -1);
```

---

## 3. DMV Queries

### Current Blocking Sessions

```sql
SELECT
    t1.resource_type,
    t1.resource_database_id,
    DB_NAME(t1.resource_database_id) AS database_name,
    t1.resource_associated_entity_id,
    t1.request_session_id AS blocked_session,
    t2.wait_type,
    t2.wait_time/1000 AS wait_seconds,
    t2.status,
    t2.blocking_session_id AS blocking_session,
    t3.login_name AS blocked_user,
    t4.login_name AS blocking_user
FROM sys.dm_tran_locks t1
JOIN sys.dm_exec_requests t2 ON t1.request_session_id = t2.session_id
LEFT JOIN sys.dm_exec_sessions t3 ON t1.request_session_id = t3.session_id
LEFT JOIN sys.dm_exec_sessions t4 ON t2.blocking_session_id = t4.session_id
WHERE t2.blocking_session_id > 0;
```

### Historical Deadlocks via Service Broker

```sql
-- Check if service broker is enabled
SELECT name, is_broker_enabled FROM sys.databases;

-- Create event notification for deadlocks
CREATE QUEUE DeadlockNotificationQueue;
CREATE SERVICE DeadlockNotificationService ON QUEUE DeadlockNotificationQueue;

CREATE EVENT NOTIFICATION DeadlockNotification
ON SERVER
FOR DEADLOCK_GRAPH
TO SERVICE 'DeadlockNotificationService', 'current database';
```

### Wait Statistics

```sql
SELECT
    wait_type,
    waiting_tasks_count,
    wait_time_ms/1000 AS wait_seconds,
    signal_wait_time_ms/1000 AS signal_wait_seconds,
    wait_time_ms * 100.0 / SUM(wait_time_ms) OVER() AS percentage
FROM sys.dm_os_wait_stats
WHERE wait_type LIKE '%LOCK%'
ORDER BY wait_time_ms DESC;
```

---

## 4. SQL Profiler (Legacy)

**Note:** SQL Profiler is deprecated. Use Extended Events instead.

### Profiler Setup

1. Open SQL Server Profiler
2. File → New Trace
3. Events tab → Select:
   - Locks → Deadlock graph
   - Locks → Lock:Deadlock
4. Run and observe

### Export to File

1. File → Export → Trace Definition
2. Save as template for reuse

---

## 5. Export to CSV

### Query for CSV Export

```sql
-- Export deadlock data in CSV format
SELECT
    DATEADD(HOUR, 8, XEvent.value('(event/@timestamp)[1]', 'datetime2')) AS beijing_time,
    CAST(XEvent.query('(event/data[@name="xml_report"]/value/deadlock)[1]') AS VARCHAR(MAX)) AS deadlock_xml
FROM (
    SELECT CAST(event_data AS XML) AS XEvent
    FROM sys.fn_xe_file_target_read_file('system_health*.xel', NULL, NULL, NULL)
) AS event_file
WHERE XEvent.value('(event/@name)[1]', 'varchar(50)') = 'xml_deadlock_report'
ORDER BY beijing_time DESC;
```

### CSV Format Expected by Analysis Scripts

```
timestamp,"<deadlock>...</deadlock>"
2026-03-31 03:09:12.123,"<deadlock>...</deadlock>"
2026-03-31 03:15:45.456,"<deadlock>...</deadlock>"
```

### PowerShell Export Script

```powershell
# Export deadlocks to CSV
$server = "YourServer"
$database = "YourDatabase"
$outputFile = "deadlocks_$(Get-Date -Format 'yyyyMMdd').csv"

$query = @"
SELECT
    CONVERT(VARCHAR(50), DATEADD(HOUR, 8, XEvent.value('(event/@timestamp)[1]', 'datetime2')), 126) + ',"' + 
    REPLACE(CAST(XEvent.query('(event/data[@name="xml_report"]/value/deadlock)[1]') AS VARCHAR(MAX)), '"', '""') + '"'
FROM (
    SELECT CAST(event_data AS XML) AS XEvent
    FROM sys.fn_xe_file_target_read_file('system_health*.xel', NULL, NULL, NULL)
) AS event_file
WHERE XEvent.value('(event/@name)[1]', 'varchar(50)') = 'xml_deadlock_report'
ORDER BY XEvent.value('(event/@timestamp)[1]', 'datetime2') DESC
"@

Invoke-Sqlcmd -ServerInstance $server -Database $database -Query $query | Export-Csv -Path $outputFile -NoTypeInformation
```

---

## Troubleshooting

### Common Issues

| Issue | Solution |
|-------|----------|
| No deadlock data | Verify Extended Events session is running |
| Old .xel files | Check max_rollover_files setting |
| Permission denied | Grant VIEW SERVER STATE permission |
| Empty deadlock graph | Check trace flag 1222 is enabled |

### Required Permissions

```sql
GRANT VIEW SERVER STATE TO [YourUser];
GRANT VIEW ANY DEFINITION TO [YourUser];
```