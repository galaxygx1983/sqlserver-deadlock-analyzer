# -*- coding: utf-8 -*-
"""
SQL Server Deadlock Analysis Script

Analyzes deadlock records from CSV export and extracts statistics:
- Transaction type distribution
- Lock mode distribution
- Affected tables and indexes
- Client application sources
- Wait resource types
- SQL statement patterns

Usage:
    1. Edit CSV_FILE_PATH below to point to your deadlock CSV
    2. Run: python analyze_deadlock.py
"""

import re
from collections import Counter
from datetime import datetime, timedelta

# ============== CONFIGURATION ==============
CSV_FILE_PATH = 'deadlock_records.csv'  # Edit this path
BEIJING_OFFSET = timedelta(hours=8)  # UTC + 8 for Beijing time
# ===========================================

def convert_to_beijing(ts_str):
    """Convert timestamp to Beijing time"""
    try:
        ts_str = ts_str.strip().lstrip('\ufeff')
        if '.' in ts_str:
            main_part, frac_part = ts_str.rsplit('.', 1)
            frac_part = frac_part[:6]
            ts_str = f'{main_part}.{frac_part}'
        dt = datetime.strptime(ts_str, '%Y-%m-%d %H:%M:%S.%f')
        return dt + BEIJING_OFFSET
    except Exception as e:
        print(f'Timestamp conversion error: {ts_str} - {e}')
        return None

def parse_deadlock_csv(filepath):
    """Parse deadlock CSV file"""
    with open(filepath, 'r', encoding='utf-8') as f:
        lines = f.readlines()

    deadlocks = []
    for line in lines:
        if not line.strip():
            continue
        parts = line.split(',"<deadlock>', 1)
        if len(parts) == 2:
            timestamp = parts[0]
            xml_content = '<deadlock>' + parts[1].rstrip('"\r\n')
            beijing_time = convert_to_beijing(timestamp)
            deadlocks.append({
                'timestamp': timestamp,
                'beijing_time': beijing_time,
                'xml': xml_content
            })

    return deadlocks

def analyze_deadlocks(deadlocks):
    """Extract statistics from deadlock records"""
    all_transactions = []
    all_lock_modes = []
    all_tables = []
    all_clients = []
    all_sql_statements = []
    wait_resources = []

    for d in deadlocks:
        xml_text = d['xml']

        # Extract transaction types
        trans = re.findall(r'transactionname=""([^""]+)""', xml_text)
        all_transactions.extend(trans)

        # Extract lock modes
        locks = re.findall(r'lockMode=""([^""]+)""', xml_text)
        all_lock_modes.extend(locks)

        # Extract table names
        tables = re.findall(r'objectname=""([^""]+)""', xml_text)
        all_tables.extend(tables)

        # Extract clients
        clients = re.findall(r'clientapp=""([^""]+)""', xml_text)
        all_clients.extend(clients)

        # Extract wait resources
        waits = re.findall(r'waitresource=""([^""]+)""', xml_text)
        wait_resources.extend(waits)

        # Extract SQL from inputbuf
        sqls = re.findall(r'<inputbuf>([^<]+)</inputbuf>', xml_text)
        all_sql_statements.extend(sqls)

    return {
        'transactions': all_transactions,
        'lock_modes': all_lock_modes,
        'tables': all_tables,
        'clients': all_clients,
        'sql_statements': all_sql_statements,
        'wait_resources': wait_resources
    }

def print_report(deadlocks, stats):
    """Print analysis report"""
    print(f'{"="*60}')
    print(f'Deadlock Analysis Report')
    print(f'{"="*60}')
    print(f'Total records: {len(deadlocks)}')

    if deadlocks[0]['beijing_time'] and deadlocks[-1]['beijing_time']:
        print(f'Time range (Beijing): {deadlocks[0]["beijing_time"]} ~ {deadlocks[-1]["beijing_time"]}')

    print(f'\n{"="*60}')
    print('Transaction Type Distribution:')
    print(f'{"="*60}')
    for k, v in Counter(stats['transactions']).most_common():
        print(f'  {k}: {v}')

    print(f'\n{"="*60}')
    print('Lock Mode Distribution:')
    print(f'{"="*60}')
    for k, v in Counter(stats['lock_modes']).most_common():
        print(f'  {k}: {v}')

    print(f'\n{"="*60}')
    print('Affected Tables:')
    print(f'{"="*60}')
    for k, v in Counter(stats['tables']).most_common(10):
        print(f'  {k}: {v}')

    print(f'\n{"="*60}')
    print('Client Applications:')
    print(f'{"="*60}')
    for k, v in Counter(stats['clients']).most_common(10):
        print(f'  {k}: {v}')

    print(f'\n{"="*60}')
    print('Wait Resource Types:')
    print(f'{"="*60}')
    resource_types = []
    for r in stats['wait_resources']:
        if r.startswith('RID:'):
            resource_types.append('RID (row lock)')
        elif r.startswith('KEY:'):
            resource_types.append('KEY (index lock)')
        elif r.startswith('PAGE:'):
            resource_types.append('PAGE (page lock)')
        elif r.startswith('OBJECT:'):
            resource_types.append('OBJECT (object lock)')
        else:
            resource_types.append(r)
    for k, v in Counter(resource_types).most_common():
        print(f'  {k}: {v}')

    print(f'\n{"="*60}')
    print('SQL Statement Types:')
    print(f'{"="*60}')
    sql_types = []
    for sql in stats['sql_statements']:
        sql_upper = sql.strip().upper()
        if sql_upper.startswith('SELECT'):
            sql_types.append('SELECT')
        elif sql_upper.startswith('MERGE'):
            sql_types.append('MERGE')
        elif sql_upper.startswith('INSERT'):
            sql_types.append('INSERT')
        elif sql_upper.startswith('UPDATE'):
            sql_types.append('UPDATE')
        elif sql_upper.startswith('DELETE'):
            sql_types.append('DELETE')
        else:
            sql_types.append('OTHER')
    for k, v in Counter(sql_types).most_common():
        print(f'  {k}: {v}')

if __name__ == '__main__':
    print(f'Loading deadlock records from: {CSV_FILE_PATH}')
    deadlocks = parse_deadlock_csv(CSV_FILE_PATH)
    print(f'Parsed {len(deadlocks)} deadlock records\n')

    stats = analyze_deadlocks(deadlocks)
    print_report(deadlocks, stats)