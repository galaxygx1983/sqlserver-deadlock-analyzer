# -*- coding: utf-8 -*-
"""
SQL Server 死锁模式深度分析脚本

深度分析死锁模式：
- 操作组合（SELECT+MERGE, SELECT+UPDATE等）
- 时间分布（按小时）
- 受害进程分析
- 索引竞争分析
- 客户端冲突配对
- 等待时间统计
- 死链分析

使用方法:
    python deadlock_pattern.py <csv_file_path>
    python deadlock_pattern.py deadlock_records.csv
    python deadlock_pattern.py  # 使用默认路径
"""

import re
import sys
import argparse
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from xml.etree import ElementTree as ET

# ============== 配置 ==============
DEFAULT_CSV_PATH = 'deadlock_records.csv'
BEIJING_OFFSET = timedelta(hours=8)
# ===========================================


def convert_to_beijing(ts_str):
    """转换时间戳为北京时间"""
    try:
        ts_str = ts_str.strip().lstrip('\ufeff')
        if '.' in ts_str:
            main_part, frac_part = ts_str.rsplit('.', 1)
            frac_part = frac_part[:6]
            ts_str = f'{main_part}.{frac_part}'
        dt = datetime.strptime(ts_str, '%Y-%m-%d %H:%M:%S.%f')
        return dt + BEIJING_OFFSET
    except Exception as e:
        print(f'时间转换错误: {ts_str} - {e}')
        return None


def parse_deadlock_csv(filepath):
    """解析死锁CSV文件"""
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


def get_sql_type(sql):
    """获取SQL语句类型"""
    sql_upper = sql.strip().upper()
    if sql_upper.startswith('SELECT'):
        return 'SELECT'
    elif sql_upper.startswith('MERGE'):
        return 'MERGE'
    elif sql_upper.startswith('INSERT'):
        return 'INSERT'
    elif sql_upper.startswith('UPDATE'):
        return 'UPDATE'
    elif sql_upper.startswith('DELETE'):
        return 'DELETE'
    else:
        return '其他'


def analyze_patterns(deadlocks):
    """分析死锁模式"""

    # 操作组合统计
    operation_combos = Counter()

    # 时间分布
    hour_dist = Counter()
    day_dist = Counter()

    # 受害者分析
    victim_trans = []
    victim_sql_types = []
    victim_clients = []

    # 索引竞争
    index_conflicts = Counter()
    table_conflicts = Counter()

    # 客户端冲突配对
    client_pairs = Counter()
    client_trans_details = Counter()

    # 等待时间
    wait_times = []

    # 死锁链分析
    deadlock_chains = []

    # 资源类型统计
    resource_type_stats = Counter()

    # 隔离级别统计
    isolation_levels = Counter()

    for d in deadlocks:
        xml_text = d['xml']

        # 提取所有进程
        process_pattern = r'process id=""([^""]+)""[^>]*?spid=""([^""]*)""[^>]*?clientapp=""([^""]*)""[^>]*?hostname=""([^""]*)""[^>]*?loginname=""([^""]*)""[^>]*?isolationlevel=""([^""]*)""[^>]*?transactionname=""([^""]+)""'
        processes_raw = re.findall(process_pattern, xml_text)

        # 备用正则模式
        if not processes_raw:
            process_pattern2 = r'<process id=""([^""]+)""[^>]*spid=""([^""]*)""[^>]*clientapp=""([^""]*)""[^>]*hostname=""([^""]*)""[^>]*loginname=""([^""]*)""[^>]*isolationlevel=""([^""]*)""'
            processes_raw2 = re.findall(process_pattern2, xml_text)
            processes_raw = [(p[0], p[1], p[2], p[3], p[4], p[5], '未知') for p in processes_raw2]

        processes = []
        for proc in processes_raw:
            proc_info = {
                'id': proc[0],
                'spid': proc[1],
                'clientapp': proc[2] if proc[2] else '未知',
                'hostname': proc[3] if proc[3] else '未知',
                'loginname': proc[4] if proc[4] else '未知',
                'isolationlevel': proc[5] if proc[5] else '未知',
                'transactionname': proc[6] if len(proc) > 6 else '未知',
                'sql': '',
                'lockMode': '',
                'waitresource': ''
            }
            processes.append(proc_info)

        # 提取每个进程的SQL和锁信息
        for proc in processes:
            proc_start = xml_text.find(f'process id=""{proc["id"]}""')
            if proc_start > 0:
                proc_end = xml_text.find('</process>', proc_start)
                if proc_end > 0:
                    proc_text = xml_text[proc_start:proc_end]
                    sql_match = re.search(r'<inputbuf>([^<]+)</inputbuf>', proc_text)
                    lock_match = re.search(r'lockMode=""([^""]*)""', proc_text)
                    wait_match = re.search(r'waitresource=""([^""]*)""', proc_text)
                    if sql_match:
                        proc['sql'] = sql_match.group(1).strip()
                    if lock_match:
                        proc['lockMode'] = lock_match.group(1)
                    if wait_match:
                        proc['waitresource'] = wait_match.group(1)

            # 收集隔离级别
            isolation_levels[proc['isolationlevel']] += 1

        # 操作组合分析
        trans_names = [p['transactionname'] for p in processes]
        sql_types = [get_sql_type(p['sql']) for p in processes]

        if len(trans_names) >= 2:
            # 构建操作组合字符串
            combo = '+'.join(sorted(set(trans_names)))
            operation_combos[combo] += 1

            # 按SQL类型组合
            sql_combo = '+'.join(sorted(set(sql_types)))
            operation_combos[f'SQL:{sql_combo}'] += 1

        # 时间分布
        if d['beijing_time']:
            hour = d['beijing_time'].strftime('%H')
            hour_dist[hour] += 1
            day = d['beijing_time'].strftime('%Y-%m-%d')
            day_dist[day] += 1

        # 受害者分析
        victim_match = re.search(r'<victimProcess id=""([^""]+)""', xml_text)
        if victim_match:
            victim_id = victim_match.group(1)
            for p in processes:
                if p['id'] == victim_id:
                    victim_trans.append(p['transactionname'])
                    victim_sql_types.append(get_sql_type(p['sql']))
                    victim_clients.append(p['clientapp'])
                    break

        # 索引竞争分析
        index_matches = re.findall(r'indexname=""([^""]+)""', xml_text)
        for idx in index_matches:
            index_conflicts[idx] += 1

        # 表竞争分析
        table_matches = re.findall(r'objectname=""([^""]+)""', xml_text)
        for tbl in table_matches:
            table_conflicts[tbl] += 1

        # 资源类型统计
        wait_resources = re.findall(r'waitresource=""([^""]+)""', xml_text)
        for res in wait_resources:
            if res.startswith('KEY:'):
                resource_type_stats['KEY（索引锁）'] += 1
            elif res.startswith('RID:'):
                resource_type_stats['RID（行锁）'] += 1
            elif res.startswith('PAGE:'):
                resource_type_stats['PAGE（页锁）'] += 1
            elif res.startswith('OBJECT:'):
                resource_type_stats['OBJECT（对象锁）'] += 1
            else:
                resource_type_stats[res] += 1

        # 客户端冲突配对
        if len(processes) >= 2:
            for i in range(len(processes)):
                for j in range(i + 1, len(processes)):
                    client_a = processes[i]['clientapp']
                    client_b = processes[j]['clientapp']
                    trans_a = processes[i]['transactionname']
                    trans_b = processes[j]['transactionname']

                    pair = tuple(sorted([client_a, client_b]))
                    client_pairs[pair] += 1

                    detail = tuple(sorted([
                        (client_a, trans_a),
                        (client_b, trans_b)
                    ], key=lambda x: (x[0], x[1])))
                    client_trans_details[detail] += 1

        # 等待时间
        times = re.findall(r'waittime=""(\d+)""', xml_text)
        wait_times.extend([int(t) for t in times])

        # 死锁链分析
        if len(processes) >= 2:
            chain = {
                'timestamp': d['timestamp'],
                'beijing_time': d['beijing_time'],
                'processes': processes,
                'victim_id': victim_id if victim_match else None
            }
            deadlock_chains.append(chain)

    return {
        'operation_combos': operation_combos,
        'hour_distribution': hour_dist,
        'day_distribution': day_dist,
        'victim_transactions': Counter(victim_trans),
        'victim_sql_types': Counter(victim_sql_types),
        'victim_clients': Counter(victim_clients),
        'index_conflicts': index_conflicts,
        'table_conflicts': table_conflicts,
        'client_pairs': client_pairs,
        'client_trans_details': client_trans_details,
        'wait_times': wait_times,
        'resource_type_stats': resource_type_stats,
        'isolation_levels': isolation_levels,
        'deadlock_chains': deadlock_chains,
        'total': len(deadlocks)
    }


def print_pattern_report(patterns, deadlocks):
    """打印模式分析报告（简体中文）"""
    total = len(deadlocks)

    print(f'{"="*70}')
    print('SQL Server 死锁模式深度分析报告')
    print(f'{"="*70}')
    print(f'总记录数: {total}')

    print(f'\n{"="*70}')
    print('【操作组合统计】')
    print(f'{"="*70}')

    # 分离事务组合和SQL组合
    trans_combos = {k: v for k, v in patterns['operation_combos'].items() if not k.startswith('SQL:')}
    sql_combos = {k.replace('SQL:', ''): v for k, v in patterns['operation_combos'].items() if k.startswith('SQL:')}

    print('\n事务类型组合:')
    for combo, count in Counter(trans_combos).most_common():
        pct = count * 100 / total if total > 0 else 0
        print(f'  {combo}: {count} 次 ({pct:.1f}%)')

    print('\nSQL语句类型组合:')
    for combo, count in Counter(sql_combos).most_common():
        pct = count * 100 / total if total > 0 else 0
        print(f'  {combo}: {count} 次 ({pct:.1f}%)')

    print(f'\n{"="*70}')
    print('【时间分布（北京时间）】')
    print(f'{"="*70}')

    print('\n按小时分布:')
    max_count = max(patterns['hour_distribution'].values()) if patterns['hour_distribution'] else 1
    for h in sorted(patterns['hour_distribution'].keys()):
        count = patterns['hour_distribution'][h]
        bar_len = int(count * 50 / max_count) if max_count > 0 else 0
        bar = '█' * bar_len
        print(f'  {h}:00: {count:3d} {bar}')

    print('\n按日期分布:')
    for day in sorted(patterns['day_distribution'].keys()):
        count = patterns['day_distribution'][day]
        print(f'  {day}: {count} 次')

    # 峰值时段分析
    peak_hour = max(patterns['hour_distribution'].keys(),
                   key=lambda x: patterns['hour_distribution'][x]) if patterns['hour_distribution'] else None
    if peak_hour:
        peak_count = patterns['hour_distribution'][peak_hour]
        print(f'\n  峰值时段: {peak_hour}:00（{peak_count}次）')

    print(f'\n{"="*70}')
    print('【受害者进程分析】')
    print(f'{"="*70}')

    print('\n受害者事务类型:')
    for k, v in patterns['victim_transactions'].most_common():
        total_victims = sum(patterns['victim_transactions'].values())
        pct = v * 100 / total_victims if total_victims > 0 else 0
        print(f'  {k}: {v} 次 ({pct:.1f}%)')

    print('\n受害者SQL类型:')
    for k, v in patterns['victim_sql_types'].most_common():
        print(f'  {k}: {v} 次')

    print('\n受害者来源客户端:')
    for k, v in patterns['victim_clients'].most_common(10):
        print(f'  {k}: {v} 次')

    print(f'\n{"="*70}')
    print('【隔离级别分布】')
    print(f'{"="*70}')
    for level, count in patterns['isolation_levels'].most_common():
        print(f'  {level}: {count}')

    print(f'\n{"="*70}')
    print('【锁资源类型统计】')
    print(f'{"="*70}')
    for res_type, count in patterns['resource_type_stats'].most_common():
        pct = count * 100 / sum(patterns['resource_type_stats'].values()) if patterns['resource_type_stats'] else 0
        print(f'  {res_type}: {count} ({pct:.1f}%)')

    print(f'\n{"="*70}')
    print('【表竞争分析】')
    print(f'{"="*70}')
    for tbl, count in patterns['table_conflicts'].most_common(15):
        print(f'  {tbl}: {count} 次')

    print(f'\n{"="*70}')
    print('【索引竞争分析】')
    print(f'{"="*70}')
    for idx, count in patterns['index_conflicts'].most_common(10):
        print(f'  {idx}: {count} 次')

    print(f'\n{"="*70}')
    print('【客户端冲突配对（前10组）】')
    print(f'{"="*70}')
    for pair, count in patterns['client_pairs'].most_common(10):
        print(f'\n  冲突次数: {count}')
        client_a = pair[0][:60] + '...' if len(pair[0]) > 60 else pair[0]
        client_b = pair[1][:60] + '...' if len(pair[1]) > 60 else pair[1]
        print(f'    客户端A: {client_a}')
        print(f'    客户端B: {client_b}')

    print(f'\n{"="*70}')
    print('【详细事务冲突（前10组）】')
    print(f'{"="*70}')
    for detail, count in patterns['client_trans_details'].most_common(10):
        print(f'\n  冲突次数: {count}')
        party1_client = detail[0][0][:50] + '...' if len(detail[0][0]) > 50 else detail[0][0]
        party2_client = detail[1][0][:50] + '...' if len(detail[1][0]) > 50 else detail[1][0]
        print(f'    方1: {detail[0][1]} 来自 {party1_client}')
        print(f'    方2: {detail[1][1]} 来自 {party2_client}')

    wait_times = patterns['wait_times']
    if wait_times:
        print(f'\n{"="*70}')
        print('【等待时间统计】')
        print(f'{"="*70}')
        sorted_times = sorted(wait_times)
        print(f'  最小值: {min(wait_times)} 毫秒')
        print(f'  最大值: {max(wait_times)} 毫秒')
        print(f'  平均值: {sum(wait_times)/len(wait_times):.0f} 毫秒')
        print(f'  中位数: {sorted_times[len(sorted_times)//2]} 毫秒')
        # P95和P99
        p95_idx = int(len(sorted_times) * 0.95)
        p99_idx = int(len(sorted_times) * 0.99)
        print(f'  P95: {sorted_times[p95_idx]} 毫秒')
        print(f'  P99: {sorted_times[p99_idx]} 毫秒')


def print_deadlock_chain_analysis(patterns, limit=10):
    """打印死锁链分析"""
    print(f'\n{"="*70}')
    print('【死锁链详细分析】')
    print(f'{"="*70}')

    chains = patterns['deadlock_chains'][:limit]

    for i, chain in enumerate(chains, 1):
        print(f'\n┌─ 死锁链 #{i} ───────────────────────────────────────────────')

        if chain['beijing_time']:
            print(f'│ 发生时间: {chain["beijing_time"].strftime("%Y-%m-%d %H:%M:%S")}')
        else:
            print(f'│ 发生时间: {chain["timestamp"]}')

        print('│ 参与进程:')
        for p in chain['processes']:
            victim_mark = ' [受害者]' if p['id'] == chain['victim_id'] else ''
            print(f'│   进程{p["id"]}{victim_mark}')
            print(f'│     - SPID: {p["spid"]}')
            print(f'│     - 应用: {p["clientapp"][:40]}...' if len(p["clientapp"]) > 40 else f'│     - 应用: {p["clientapp"]}')
            print(f'│     - 事务: {p["transactionname"]}')
            print(f'│     - 锁模式: {p["lockMode"]}')
            print(f'│     - 等待: {p["waitresource"][:50]}...' if len(p["waitresource"]) > 50 else f'│     - 等待: {p["waitresource"]}')
            if p['sql']:
                sql_preview = p['sql'][:100]
                print(f'│     - SQL: {sql_preview}...')

        print('│ 死锁形成:')
        if len(chain['processes']) >= 2:
            p1, p2 = chain['processes'][0], chain['processes'][1]
            print(f'│   进程{p1["id"]} 持有锁 → 等待进程{p2["id"]}的锁')
            print(f'│   进程{p2["id"]} 持有锁 → 等待进程{p1["id"]}的锁')
            print(f'│   形成循环等待 → 死锁!')
            if chain['victim_id']:
                print(f'│   SQL Server牺牲进程{chain["victim_id"]}解除死锁')

        print('└────────────────────────────────────────────────────────────')

    if len(patterns['deadlock_chains']) > limit:
        remaining = len(patterns['deadlock_chains']) - limit
        print(f'\n  ... 还有 {remaining} 个死锁链未显示 ...')


def generate_markdown_pattern_report(patterns, deadlocks, limit=10):
    """生成 Markdown 格式的死锁模式分析报告"""
    lines = []
    
    # 报告标题
    lines.append('# SQL Server 死锁模式深度分析报告\n')
    
    # 基本信息
    lines.append('**报告生成时间:** ' + datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
    lines.append(f'**死锁总数:** {len(deadlocks)}')
    
    if deadlocks and deadlocks[0]['beijing_time'] and deadlocks[-1]['beijing_time']:
        lines.append(f'**时间范围（北京时间）:** {deadlocks[0]["beijing_time"]} ~ {deadlocks[-1]["beijing_time"]}')
    
    lines.append('\n---\n')
    
    # 执行摘要
    lines.append('## 一、执行摘要\n')
    
    # 主要操作组合
    trans_combos = {k: v for k, v in patterns['operation_combos'].items() if not k.startswith('SQL:')}
    if trans_combos:
        top_combo = Counter(trans_combos).most_common(1)
        lines.append(f'- **主要操作组合:** {top_combo[0][0]} ({top_combo[0][1]} 次)')
    
    # 峰值时段
    if patterns['hour_distribution']:
        peak_hour = max(patterns['hour_distribution'].keys(), 
                        key=lambda x: patterns['hour_distribution'][x])
        lines.append(f'- **峰值时段:** {peak_hour}:00 ({patterns["hour_distribution"][peak_hour]} 次)')
    
    lines.append('\n---\n')
    
    # 操作组合分析
    lines.append('## 二、操作组合分析\n')
    
    # 事务类型组合
    trans_combos = {k: v for k, v in patterns['operation_combos'].items() if not k.startswith('SQL:')}
    if trans_combos:
        lines.append('### 2.1 事务类型组合\n')
        lines.append('| 事务组合 | 次数 | 占比 |')
        lines.append('|----------|------|------|')
        for combo, count in Counter(trans_combos).most_common():
            pct = count * 100 / len(deadlocks) if len(deadlocks) else 0
            lines.append(f'| {combo} | {count} | {pct:.1f}% |')
        
        lines.append('\n')
    
    # SQL语句类型组合
    sql_combos = {k.replace('SQL:', ''): v for k, v in patterns['operation_combos'].items() if k.startswith('SQL:')}
    if sql_combos:
        lines.append('### 2.2 SQL语句类型组合\n')
        lines.append('| SQL组合 | 次数 | 占比 |')
        lines.append('|---------|------|------|')
        for combo, count in Counter(sql_combos).most_common():
            pct = count * 100 / len(deadlocks) if len(deadlocks) else 0
            lines.append(f'| {combo} | {count} | {pct:.1f}% |')
    
    lines.append('\n')
    
    # 时间分布
    lines.append('## 三、时间分布（北京时间）\n')
    
    # 按小时分布
    lines.append('### 3.1 按小时分布\n')
    lines.append('| 小时 | 次数 | 分布 |')
    lines.append('|------|------|------|')
    
    max_count = max(patterns['hour_distribution'].values()) if patterns['hour_distribution'] else 1
    for h in sorted(patterns['hour_distribution'].keys()):
        count = patterns['hour_distribution'][h]
        bar_len = int(count * 20 / max_count) if max_count > 0 else 0
        bar = '█' * bar_len
        lines.append(f'| {h}:00 | {count} | {bar} |')
    
    lines.append('\n')
    
    # 按日期分布
    if patterns['day_distribution']:
        lines.append('### 3.2 按日期分布\n')
        lines.append('| 日期 | 次数 |')
        lines.append('|------|------|')
        for day in sorted(patterns['day_distribution'].keys()):
            count = patterns['day_distribution'][day]
            lines.append(f'| {day} | {count} |')
    
    lines.append('\n')
    
    # 受害者进程分析
    lines.append('## 四、受害者进程分析\n')
    
    lines.append('### 4.1 受害者事务类型\n')
    lines.append('| 事务类型 | 次数 | 占比 |')
    lines.append('|----------|------|------|')
    total_victims = sum(patterns['victim_transactions'].values())
    for k, v in patterns['victim_transactions'].most_common():
        pct = v * 100 / total_victims if total_victims else 0
        lines.append(f'| {k} | {v} | {pct:.1f}% |')
    
    lines.append('\n')
    
    lines.append('### 4.2 受害者SQL类型\n')
    lines.append('| SQL类型 | 次数 |')
    lines.append('|---------|------|')
    for k, v in patterns['victim_sql_types'].most_common():
        lines.append(f'| {k} | {v} |')
    
    lines.append('\n')
    
    lines.append('### 4.3 受害者来源应用（Top 10）\n')
    lines.append('| 应用程序 | 次数 |')
    lines.append('|----------|------|')
    for k, v in patterns['victim_clients'].most_common(10):
        lines.append(f'| {k} | {v} |')
    
    lines.append('\n')
    
    # 隔离级别分布
    if patterns['isolation_levels']:
        lines.append('## 五、隔离级别分布\n')
        lines.append('| 隔离级别 | 次数 |')
        lines.append('|----------|------|')
        for level, count in patterns['isolation_levels'].most_common():
            lines.append(f'| {level} | {count} |')
        
        lines.append('\n')
    
    # 锁资源类型
    lines.append('## 六、锁资源类型统计\n')
    lines.append('| 资源类型 | 次数 | 占比 |')
    lines.append('|----------|------|------|')
    total_resources = sum(patterns['resource_type_stats'].values())
    for res_type, count in patterns['resource_type_stats'].most_common():
        pct = count * 100 / total_resources if total_resources else 0
        lines.append(f'| {res_type} | {count} | {pct:.1f}% |')
    
    lines.append('\n')
    
    # 表竞争分析
    lines.append('## 七、表竞争分析（Top 15）\n')
    lines.append('| 表名 | 出现次数 |')
    lines.append('|------|----------|')
    for tbl, count in patterns['table_conflicts'].most_common(15):
        lines.append(f'| {tbl} | {count} |')
    
    lines.append('\n')
    
    # 索引竞争分析
    if patterns['index_conflicts']:
        lines.append('## 八、索引竞争分析（Top 10）\n')
        lines.append('| 索引名 | 出现次数 |')
        lines.append('|--------|----------|')
        for idx, count in patterns['index_conflicts'].most_common(10):
            lines.append(f'| {idx} | {count} |')
        
        lines.append('\n')
    
    # 客户端冲突配对
    lines.append('## 九、客户端冲突配对（Top 10）\n')
    lines.append('| 排名 | 客户端A | 客户端B | 冲突次数 |')
    lines.append('|------|----------|----------|----------|')
    for i, (pair, count) in enumerate(patterns['client_pairs'].most_common(10), 1):
        client_a = pair[0][:40] + '...' if len(pair[0]) > 40 else pair[0]
        client_b = pair[1][:40] + '...' if len(pair[1]) > 40 else pair[1]
        lines.append(f'| {i} | {client_a} | {client_b} | {count} |')
    
    lines.append('\n')
    
    # 等待时间统计
    if patterns['wait_times']:
        lines.append('## 十、等待时间统计\n')
        sorted_times = sorted(patterns['wait_times'])
        lines.append(f'- **最小值:** {min(patterns["wait_times"])} 毫秒')
        lines.append(f'- **最大值:** {max(patterns["wait_times"])} 毫秒')
        lines.append(f'- **平均值:** {sum(patterns["wait_times"])/len(patterns["wait_times"]):.0f} 毫秒')
        lines.append(f'- **中位数:** {sorted_times[len(sorted_times)//2]} 毫秒')
        
        p95_idx = int(len(sorted_times) * 0.95)
        p99_idx = int(len(sorted_times) * 0.99)
        lines.append(f'- **P95:** {sorted_times[p95_idx]} 毫秒')
        lines.append(f'- **P99:** {sorted_times[p99_idx]} 毫秒')
        
        lines.append('\n')
    
    # 死锁链详细分析
    if patterns['deadlock_chains']:
        lines.append('---\n')
        lines.append('## 十一、死锁链详细分析\n')
        
        chains = patterns['deadlock_chains'][:limit]
        
        for i, chain in enumerate(chains, 1):
            lines.append(f'### 11.{i} 死锁链 #{i}\n')
            
            if chain['beijing_time']:
                lines.append(f'**发生时间:** {chain["beijing_time"].strftime("%Y-%m-%d %H:%M:%S")}')
            else:
                lines.append(f'**发生时间:** {chain["timestamp"]}')
            
            lines.append('\n**参与进程:**\n')
            for p in chain['processes']:
                victim_mark = ' **[受害者]**' if p['id'] == chain['victim_id'] else ''
                lines.append(f'- **进程{p["id"]}**{victim_mark}')
                lines.append(f'  - SPID: {p["spid"]}')
                lines.append(f'  - 应用: {p["clientapp"]}')
                lines.append(f'  - 事务: {p["transactionname"]}')
                lines.append(f'  - 锁模式: {p["lockMode"]}')
                lines.append(f'  - 等待: {p["waitresource"]}')
                if p['sql']:
                    sql_preview = p['sql'][:200]
                    lines.append(f'  - SQL: {sql_preview}...')
            
            lines.append('\n**死锁形成:**')
            if len(chain['processes']) >= 2:
                p1, p2 = chain['processes'][0], chain['processes'][1]
                lines.append(f'- 进程{p1["id"]} 持有锁 → 等待进程{p2["id"]}的锁')
                lines.append(f'- 进程{p2["id"]} 持有锁 → 等待进程{p1["id"]}的锁')
                lines.append(f'- 形成循环等待 → 死锁!')
                if chain['victim_id']:
                    lines.append(f'- SQL Server牺牲进程{chain["victim_id"]}解除死锁')
            
            lines.append('\n---\n')
            
            if i >= limit:
                break
        
        if len(patterns['deadlock_chains']) > limit:
            remaining = len(patterns['deadlock_chains']) - limit
            lines.append(f'*... 还有 {remaining} 个死锁链未显示 ...*\n')
    
    lines.append('\n---\n')
    lines.append('*报告由 SQL Server 死锁分析器生成*')
    
    return '\n'.join(lines)


def main():
    parser = argparse.ArgumentParser(description='SQL Server 死锁模式深度分析工具')
    parser.add_argument('csv_file', nargs='?', default=DEFAULT_CSV_PATH,
                        help=f'死锁CSV文件路径（默认: {DEFAULT_CSV_PATH})')
    parser.add_argument('--chain', '-c', action='store_true',
                        help='显示死锁链详细分析')
    parser.add_argument('--limit', '-l', type=int, default=10,
                        help='死锁链分析显示数量上限（默认: 10）')
    parser.add_argument('--output', '-o', type=str, default=None,
                        help='输出报告到指定文件')
    parser.add_argument('--format', '-f', type=str, choices=['text', 'markdown'], default='text',
                        help='输出格式（text 或 markdown，默认: text）')
    parser.add_argument('--markdown', '-m', action='store_true',
                        help='（已弃用，使用 --format markdown）输出 Markdown 格式报告')

    args = parser.parse_args()
    
    # 兼容性处理
    if args.markdown:
        args.format = 'markdown'

    print(f'正在加载死锁记录: {args.csv_file}')

    try:
        deadlocks = parse_deadlock_csv(args.csv_file)
    except FileNotFoundError:
        print(f'错误: 文件未找到 - {args.csv_file}')
        sys.exit(1)
    except Exception as e:
        print(f'错误: 无法解析文件 - {e}')
        sys.exit(1)

    print(f'已解析 {len(deadlocks)} 个死锁记录\n')

    if len(deadlocks) == 0:
        print('未找到任何死锁记录')
        sys.exit(0)

    patterns = analyze_patterns(deadlocks)

    # 输出到文件或屏幕
    if args.format == 'markdown':
        # 对于 Markdown，默认包含死锁链详细分析（如果存在）
        report = generate_markdown_pattern_report(patterns, deadlocks, args.limit)
        if args.output:
            with open(args.output, 'w', encoding='utf-8') as f:
                f.write(report)
            print(f'Markdown 格式报告已保存到: {args.output}')
        else:
            print(report)
    else:
        # 文本格式输出
        if args.output:
            import io
            output_buffer = io.StringIO()

            import sys as sys_module
            old_stdout = sys_module.stdout
            sys_module.stdout = output_buffer

            print_pattern_report(patterns, deadlocks)
            if args.chain:
                print_deadlock_chain_analysis(patterns, args.limit)

            sys_module.stdout = old_stdout

            with open(args.output, 'w', encoding='utf-8') as f:
                f.write(output_buffer.getvalue())

            print(f'报告已保存到: {args.output}')
        else:
            print_pattern_report(patterns, deadlocks)
            if args.chain:
                print_deadlock_chain_analysis(patterns, args.limit)


if __name__ == '__main__':
    main()