# -*- coding: utf-8 -*-
"""
SQL Server Deadlock Pattern Analysis Script

Deep dive analysis for deadlock pattern identification:
- Deadlock operation combinations (SELECT+MERGE, SELECT+UPDATE)
- Time distribution by hour
- Victim process analysis
- Index contention analysis
- Client conflict pairs
- Wait time statistics

Usage:
    1. Edit CSV_FILE_PATH below to point to your deadlock CSV
    2. Run: python deadlock_pattern.py
"""

import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta

# ============== CONFIGURATION ==============
CSV_FILE_PATH = 'deadlock_records.csv'  # Edit this path
BEIJING_OFFSET = timedelta(hours=8)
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
        print(f'Time conversion error: {ts_str} - {e}')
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
            beijing_ts = convert_to_beijing(timestamp)
            deadlocks.append({
                'timestamp': timestamp,
                'beijing_time': beijing_ts,
                'xml': xml_content
            })
    return deadlocks

def analyze_patterns(deadlocks):
    """Analyze deadlock patterns"""

    # Operation combinations
    select_merge_count = 0
    select_update_count = 0
    merge_merge_count = 0
    other_count = 0

    # Time distribution
    hour_dist = Counter()

    # Victim analysis
    victim_trans = []

    # Index conflicts
    index_conflicts = []

    # Client pairs
    client_pairs = []
    client_trans_details = []

    # Wait times
    wait_times = []

    for d in deadlocks:
        xml_text = d['xml']

        # Operation combinations
        trans = re.findall(r'transactionname=""([^""]+)""', xml_text)
        if len(trans) >= 2:
            if 'SELECT' in trans and 'MERGE' in trans:
                select_merge_count += 1
            elif 'SELECT' in trans and 'UPDATE' in trans:
                select_update_count += 1
            elif trans.count('MERGE') >= 2:
                merge_merge_count += 1
            else:
                other_count += 1

        # Time distribution
        if d['beijing_time']:
            hour = d['beijing_time'].strftime('%H')
            hour_dist[hour] += 1

        # Victim analysis
        victim_match = re.search(r'<victimProcess id=""([^""]+)""', xml_text)
        if victim_match:
            victim_id = victim_match.group(1)
            proc_start = xml_text.find(f'process id=""{victim_id}""')
            if proc_start > 0:
                proc_end = xml_text.find('</process>', proc_start)
                if proc_end > 0:
                    proc_text = xml_text[proc_start:proc_end]
                    trans_match = re.search(r'transactionname=""([^""]+)""', proc_text)
                    if trans_match:
                        victim_trans.append(trans_match.group(1))

        # Index conflicts
        index_matches = re.findall(r'indexname=""([^""]+)""', xml_text)
        index_conflicts.extend(index_matches)

        # Client pairs
        process_pattern = r'process id=""([^""]+)""[^>]*?transactionname=""([^""]+)""[^>]*?clientapp=""([^""]+)""'
        processes = re.findall(process_pattern, xml_text)
        if not processes:
            process_pattern2 = r'process id=""([^""]+)""[^>]*?clientapp=""([^""]+)""[^>]*?transactionname=""([^""]+)""'
            processes2 = re.findall(process_pattern2, xml_text)
            processes = [(p[0], p[2], p[1]) for p in processes2]

        if len(processes) >= 2:
            for i in range(len(processes)):
                for j in range(i+1, len(processes)):
                    client_a, trans_a = processes[i][2], processes[i][1]
                    client_b, trans_b = processes[j][2], processes[j][1]
                    pair = tuple(sorted([client_a, client_b]))
                    client_pairs.append(pair)
                    detail = tuple(sorted([
                        (client_a, trans_a),
                        (client_b, trans_b)
                    ], key=lambda x: (x[0], x[1])))
                    client_trans_details.append(detail)

        # Wait times
        times = re.findall(r'waittime=""(\d+)""', xml_text)
        wait_times.extend([int(t) for t in times])

    return {
        'operation_stats': {
            'select_merge': select_merge_count,
            'select_update': select_update_count,
            'merge_merge': merge_merge_count,
            'other': other_count,
            'total': len(deadlocks)
        },
        'hour_distribution': hour_dist,
        'victim_transactions': Counter(victim_trans),
        'index_conflicts': Counter(index_conflicts),
        'client_pairs': Counter(client_pairs),
        'client_trans_details': Counter(client_trans_details),
        'wait_times': wait_times
    }

def print_pattern_report(patterns, deadlocks):
    """Print pattern analysis report"""
    total = len(deadlocks)
    ops = patterns['operation_stats']

    print(f'{"="*70}')
    print('Deadlock Pattern Analysis Report')
    print(f'{"="*70}')

    print(f'\nTotal records: {total}')

    print(f'\n{"="*70}')
    print('Operation Combination Statistics:')
    print(f'{"="*70}')
    print(f'  SELECT + MERGE: {ops["select_merge"]} ({ops["select_merge"]*100/total:.1f}%)')
    print(f'  SELECT + UPDATE: {ops["select_update"]} ({ops["select_update"]*100/total:.1f}%)')
    print(f'  MERGE + MERGE: {ops["merge_merge"]} ({ops["merge_merge"]*100/total:.1f}%)')
    print(f'  Other: {ops["other"]}')

    print(f'\n{"="*70}')
    print('Hourly Distribution (Beijing Time):')
    print(f'{"="*70}')
    for h in sorted(patterns['hour_distribution'].keys()):
        count = patterns['hour_distribution'][h]
        bar = '█' * min(50, count // 2)
        print(f'  {h}:00: {count:3d} {bar}')

    print(f'\n{"="*70}')
    print('Victim Transaction Analysis:')
    print(f'{"="*70}')
    for k, v in patterns['victim_transactions'].most_common():
        print(f'  {k}: {v} ({v*100/sum(patterns["victim_transactions"].values()):.1f}%)')

    print(f'\n{"="*70}')
    print('Index Contention:')
    print(f'{"="*70}')
    for k, v in patterns['index_conflicts'].most_common(10):
        print(f'  {k}: {v}')

    print(f'\n{"="*70}')
    print('Client Conflict Pairs (Top 10):')
    print(f'{"="*70}')
    for pair, count in patterns['client_pairs'].most_common(10):
        print(f'  Conflict count: {count}')
        print(f'    Client A: {pair[0][:60]}...' if len(pair[0]) > 60 else f'    Client A: {pair[0]}')
        print(f'    Client B: {pair[1][:60]}...' if len(pair[1]) > 60 else f'    Client B: {pair[1]}')
        print()

    print(f'{"="*70}')
    print('Detailed Transaction Conflicts (Top 10):')
    print(f'{"="*70}')
    for detail, count in patterns['client_trans_details'].most_common(10):
        print(f'  Conflict count: {count}')
        print(f'    Party 1: {detail[0][1]} from {detail[0][0][:50]}...' if len(detail[0][0]) > 50 else f'    Party 1: {detail[0][1]} from {detail[0][0]}')
        print(f'    Party 2: {detail[1][1]} from {detail[1][0][:50]}...' if len(detail[1][0]) > 50 else f'    Party 2: {detail[1][1]} from {detail[1][0]}')
        print()

    wait_times = patterns['wait_times']
    if wait_times:
        print(f'{"="*70}')
        print('Wait Time Statistics:')
        print(f'{"="*70}')
        print(f'  Min: {min(wait_times)} ms')
        print(f'  Max: {max(wait_times)} ms')
        print(f'  Avg: {sum(wait_times)/len(wait_times):.0f} ms')
        print(f'  Median: {sorted(wait_times)[len(wait_times)//2]} ms')

if __name__ == '__main__':
    print(f'Loading deadlock records from: {CSV_FILE_PATH}')
    deadlocks = parse_deadlock_csv(CSV_FILE_PATH)
    print(f'Parsed {len(deadlocks)} deadlock records\n')

    patterns = analyze_patterns(deadlocks)
    print_pattern_report(patterns, deadlocks)