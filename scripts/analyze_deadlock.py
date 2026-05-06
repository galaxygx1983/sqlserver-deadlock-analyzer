# -*- coding: utf-8 -*-
"""
SQL Server 死锁分析脚本

分析死锁记录并生成统计报告：
- 事务类型分布
- 锁模式分布
- 受影响的表和索引
- 客户端应用程序来源
- 等待资源类型
- SQL语句模式
- 单个死锁详细分析（归类）

使用方法:
    python analyze_deadlock.py <csv_file_path>
    python analyze_deadlock.py deadlock_records.csv
    python analyze_deadlock.py  # 使用默认路径
"""

import re
import sys
import argparse
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from xml.etree import ElementTree as ET

# ============== 配置 ==============
DEFAULT_CSV_PATH = 'deadlock_records.csv'
BEIJING_OFFSET = timedelta(hours=8)  # UTC + 8 北京时间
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
        print(f'时间戳转换错误: {ts_str} - {e}')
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
            beijing_time = convert_to_beijing(timestamp)
            deadlocks.append({
                'timestamp': timestamp,
                'beijing_time': beijing_time,
                'xml': xml_content
            })

    return deadlocks


def parse_single_deadlock(xml_text):
    """解析单个死锁XML，提取详细信息"""
    try:
        # 清理XML中的双引号转义
        clean_xml = xml_text.replace('""', '"')
        root = ET.fromstring(clean_xml)
    except ET.ParseError as e:
        # 如果解析失败，使用正则表达式提取
        return parse_deadlock_with_regex(xml_text)

    result = {
        'victim_process': None,
        'processes': [],
        'resources': [],
        'deadlock_chain': []
    }

    # 提取受害者进程
    victim_list = root.findall('.//victim-list/victimProcess')
    if victim_list:
        result['victim_process'] = victim_list[0].get('id')

    # 提取所有进程信息
    for proc in root.findall('.//process-list/process'):
        proc_info = {
            'id': proc.get('id'),
            'spid': proc.get('spid'),
            'clientapp': proc.get('clientapp', '未知'),
            'hostname': proc.get('hostname', '未知'),
            'loginname': proc.get('loginname', '未知'),
            'isolationlevel': proc.get('isolationlevel', '未知'),
            'transactionname': proc.get('transactionname', '未知'),
            'lasttranstarted': proc.get('lasttranstarted', ''),
            'lockMode': '',
            'waitresource': '',
            'waittime': '',
            'sql_statement': ''
        }

        # 提取等待信息
        wait_info = proc.find('.//waitInfo')
        if wait_info is not None:
            proc_info['lockMode'] = wait_info.get('lockMode', '')
            proc_info['waitresource'] = wait_info.get('waitresource', '')
            proc_info['waittime'] = wait_info.get('waittime', '')

        # 提取SQL语句
        inputbuf = proc.find('.//inputbuf')
        if inputbuf is not None and inputbuf.text:
            proc_info['sql_statement'] = inputbuf.text.strip()[:500]

        result['processes'].append(proc_info)

    # 提取资源信息
    for resource in root.findall('.//resource-list/*'):
        res_info = {
            'type': resource.tag,
            'objectname': resource.get('objectname', ''),
            'indexname': resource.get('indexname', ''),
            'mode': resource.get('mode', ''),
            'associatedIdn': resource.get('associatedIdn', '')
        }
        result['resources'].append(res_info)

    return result


def parse_deadlock_with_regex(xml_text):
    """使用正则表达式解析死锁XML（备用方法）"""
    result = {
        'victim_process': None,
        'processes': [],
        'resources': [],
        'deadlock_chain': []
    }

    # 提取受害者进程ID
    victim_match = re.search(r'<victimProcess id="([^"]+)"', xml_text)
    if victim_match:
        result['victim_process'] = victim_match.group(1)

    # 提取进程信息
    proc_pattern = r'<process id="([^"]+)"[^>]*?spid="([^"]*)"[^>]*?clientapp="([^"]*)"[^>]*?hostname="([^"]*)"[^>]*?loginname="([^"]*)"[^>]*?isolationlevel="([^"]*)"[^>]*?transactionname="([^"]*)"'
    processes = re.findall(proc_pattern, xml_text)

    for proc in processes:
        proc_info = {
            'id': proc[0],
            'spid': proc[1],
            'clientapp': proc[2] if proc[2] else '未知',
            'hostname': proc[3] if proc[3] else '未知',
            'loginname': proc[4] if proc[4] else '未知',
            'isolationlevel': proc[5] if proc[5] else '未知',
            'transactionname': proc[6] if proc[6] else '未知',
            'lockMode': '',
            'waitresource': '',
            'waittime': '',
            'sql_statement': ''
        }

        # 提取该进程的等待信息
        proc_start = xml_text.find(f'process id="{proc[0]}"')
        if proc_start > 0:
            proc_end = xml_text.find('</process>', proc_start)
            if proc_end > 0:
                proc_text = xml_text[proc_start:proc_end]
                lock_match = re.search(r'lockMode="([^"]*)"', proc_text)
                wait_match = re.search(r'waitresource="([^"]*)"', proc_text)
                time_match = re.search(r'waittime="([^"]*)"', proc_text)
                if lock_match:
                    proc_info['lockMode'] = lock_match.group(1)
                if wait_match:
                    proc_info['waitresource'] = wait_match.group(1)
                if time_match:
                    proc_info['waittime'] = time_match.group(1)

                # 提取SQL语句
                sql_match = re.search(r'<inputbuf>([^<]+)</inputbuf>', proc_text)
                if sql_match:
                    proc_info['sql_statement'] = sql_match.group(1).strip()[:500]

        result['processes'].append(proc_info)

    # 提取锁资源信息
    key_pattern = r'<keylock[^>]*?objectname="([^"]*)"[^>]*?indexname="([^"]*)"[^>]*?mode="([^"]*)"'
    page_pattern = r'<pagelock[^>]*?objectname="([^"]*)"[^>]*?mode="([^"]*)"'
    object_pattern = r'<objectlock[^>]*?objectname="([^"]*)"[^>]*?mode="([^"]*)"'
    rid_pattern = r'<ridlock[^>]*?objectname="([^"]*)"[^>]*?mode="([^"]*)"'

    for match in re.findall(key_pattern, xml_text):
        result['resources'].append({
            'type': 'KEY',
            'objectname': match[0],
            'indexname': match[1],
            'mode': match[2]
        })

    for match in re.findall(page_pattern, xml_text):
        result['resources'].append({
            'type': 'PAGE',
            'objectname': match[0],
            'indexname': '',
            'mode': match[1]
        })

    for match in re.findall(object_pattern, xml_text):
        result['resources'].append({
            'type': 'OBJECT',
            'objectname': match[0],
            'indexname': '',
            'mode': match[2]
        })

    for match in re.findall(rid_pattern, xml_text):
        result['resources'].append({
            'type': 'RID',
            'objectname': match[0],
            'indexname': '',
            'mode': match[1]
        })

    return result


def classify_deadlock(deadlock_detail):
    """对死锁进行分类"""
    processes = deadlock_detail['processes']
    if len(processes) < 2:
        return '未知类型', '进程数量不足'

    # 提取事务类型
    trans_types = [p['transactionname'] for p in processes]
    lock_modes = [p['lockMode'] for p in processes if p['lockMode']]
    sql_types = []
    for p in processes:
        sql = p['sql_statement'].upper().strip()
        if sql.startswith('SELECT'):
            sql_types.append('SELECT')
        elif sql.startswith('MERGE'):
            sql_types.append('MERGE')
        elif sql.startswith('INSERT'):
            sql_types.append('INSERT')
        elif sql.startswith('UPDATE'):
            sql_types.append('UPDATE')
        elif sql.startswith('DELETE'):
            sql_types.append('DELETE')
        else:
            sql_types.append('OTHER')

    # 分类逻辑
    # 1. 读-写冲突
    if ('SELECT' in sql_types and ('MERGE' in sql_types or 'UPDATE' in sql_types or 'INSERT' in sql_types or 'DELETE' in sql_types)):
        return '读写冲突', 'SELECT查询与写入操作（MERGE/UPDATE/INSERT/DELETE）之间的锁冲突'

    # 2. 写-写冲突
    write_ops = ['MERGE', 'UPDATE', 'INSERT', 'DELETE']
    write_count = sum(1 for t in sql_types if t in write_ops)
    if write_count >= 2:
        return '写写冲突', '多个写入操作之间的锁冲突'

    # 3. 读-读冲突（通常不会导致死锁，除非有特殊情况）
    if all(t == 'SELECT' for t in sql_types):
        return '读读冲突', '多个SELECT查询之间的意外锁冲突（可能涉及锁升级）'

    # 4. 交叉表死锁
    tables = set()
    for r in deadlock_detail['resources']:
        if r['objectname']:
            tables.add(r['objectname'])
    if len(tables) >= 2:
        return '跨表死锁', '涉及多个表的锁资源形成的死锁链'

    # 5. 索引竞争
    indexes = [r['indexname'] for r in deadlock_detail['resources'] if r['indexname']]
    if len(indexes) >= 2:
        return '索引竞争', '多个索引资源之间的锁冲突'

    # 默认分类
    trans_combo = '+'.join(sorted(set(trans_types)))
    return '其他类型', f'事务组合: {trans_combo}'


def analyze_single_deadlock(deadlock):
    """分析单个死锁并生成详细报告"""
    detail = parse_single_deadlock(deadlock['xml'])
    category, category_desc = classify_deadlock(detail)

    report = {
        'timestamp': deadlock['timestamp'],
        'beijing_time': deadlock['beijing_time'],
        'category': category,
        'category_desc': category_desc,
        'victim_process': detail['victim_process'],
        'processes': detail['processes'],
        'resources': detail['resources'],
        'analysis': ''
    }

    # 生成分析文本
    analysis_lines = []

    # 死锁基本信息
    if deadlock['beijing_time']:
        analysis_lines.append(f"**发生时间:** {deadlock['beijing_time'].strftime('%Y-%m-%d %H:%M:%S')}")
    else:
        analysis_lines.append(f"**发生时间:** {deadlock['timestamp']}")

    analysis_lines.append(f"**死锁类型:** {category}")
    analysis_lines.append(f"**类型说明:** {category_desc}")

    # 受害者进程
    victim = detail['victim_process']
    analysis_lines.append(f"**被牺牲进程:** {victim if victim else '未知'}")

    # 查找受害者进程详细信息
    victim_proc = None
    for p in detail['processes']:
        if p['id'] == victim:
            victim_proc = p
            break

    if victim_proc:
        analysis_lines.append("")
        analysis_lines.append("**被牺牲进程详情:**")
        analysis_lines.append(f"- 应用程序: {victim_proc['clientapp']}")
        analysis_lines.append(f"- 主机名: {victim_proc['hostname']}")
        analysis_lines.append(f"- 登录名: {victim_proc['loginname']}")
        analysis_lines.append(f"- 事务类型: {victim_proc['transactionname']}")
        analysis_lines.append(f"- 隔离级别: {victim_proc['isolationlevel']}")
        if victim_proc['sql_statement']:
            analysis_lines.append(f"- SQL语句: {victim_proc['sql_statement'][:300]}...")

    # 参与进程列表
    analysis_lines.append("\n**参与进程:**")
    for i, p in enumerate(detail['processes'], 1):
        victim_marker = " **[受害者]**" if p['id'] == victim else ""
        analysis_lines.append(f"**进程{i}**{victim_marker}: ID={p['id']}, SPID={p['spid']}")
        analysis_lines.append(f"- 应用程序: {p['clientapp']}")
        analysis_lines.append(f"- 事务类型: {p['transactionname']}")
        analysis_lines.append(f"- 锁模式: {p['lockMode']}")
        analysis_lines.append(f"- 等待资源: {p['waitresource']}")
        if p['sql_statement']:
            sql_preview = p['sql_statement'][:200]
            analysis_lines.append(f"- SQL: {sql_preview}...")
        analysis_lines.append("")

    # 锁资源
    analysis_lines.append("**锁资源:**")
    if detail['resources']:
        analysis_lines.append("| 类型 | 对象 | 索引 | 模式 |")
        analysis_lines.append("|------|------|------|------|")
        for r in detail['resources']:
            analysis_lines.append(f"| {r['type']} | {r['objectname']} | {r['indexname']} | {r['mode']} |")
    else:
        analysis_lines.append("无锁资源信息")

    # 死锁链分析
    analysis_lines.append("\n**死锁形成分析:**")
    if len(detail['processes']) >= 2:
        p1, p2 = detail['processes'][0], detail['processes'][1]
        analysis_lines.append(f"- 进程{p1['id']} 持有锁资源，等待其他锁")
        analysis_lines.append(f"- 进程{p2['id']} 持有另一锁资源，等待进程{p1['id']}持有的锁")
        analysis_lines.append(f"- 形成循环等待链，导致死锁")
        analysis_lines.append(f"- SQL Server 选择进程{victim}作为牺牲者，回滚其事务")

    report['analysis'] = '\n'.join(analysis_lines)
    return report


def analyze_all_deadlocks(deadlocks):
    """分析所有死锁并生成统计"""
    all_transactions = []
    all_lock_modes = []
    all_tables = []
    all_clients = []
    all_sql_statements = []
    wait_resources = []
    category_counts = Counter()

    detailed_reports = []

    for d in deadlocks:
        xml_text = d['xml']

        # 提取事务类型
        trans = re.findall(r'transactionname=""([^""]+)""', xml_text)
        all_transactions.extend(trans)

        # 提取锁模式
        locks = re.findall(r'lockMode=""([^""]+)""', xml_text)
        all_lock_modes.extend(locks)

        # 提取表名
        tables = re.findall(r'objectname=""([^""]+)""', xml_text)
        all_tables.extend(tables)

        # 提取客户端
        clients = re.findall(r'clientapp=""([^""]+)""', xml_text)
        all_clients.extend(clients)

        # 提取等待资源
        waits = re.findall(r'waitresource=""([^""]+)""', xml_text)
        wait_resources.extend(waits)

        # 提取SQL
        sqls = re.findall(r'<inputbuf>([^<]+)</inputbuf>', xml_text)
        all_sql_statements.extend(sqls)

        # 分析单个死锁并归类
        report = analyze_single_deadlock(d)
        detailed_reports.append(report)
        category_counts[report['category']] += 1

    return {
        'transactions': all_transactions,
        'lock_modes': all_lock_modes,
        'tables': all_tables,
        'clients': all_clients,
        'sql_statements': all_sql_statements,
        'wait_resources': wait_resources,
        'category_counts': category_counts,
        'detailed_reports': detailed_reports
    }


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


def print_report(deadlocks, stats):
    """打印分析报告（简体中文）"""
    print(f'{"="*70}')
    print('SQL Server 死锁分析报告')
    print(f'{"="*70}')
    print(f'总记录数: {len(deadlocks)}')

    if deadlocks and deadlocks[0]['beijing_time'] and deadlocks[-1]['beijing_time']:
        print(f'时间范围（北京时间）: {deadlocks[0]["beijing_time"]} ~ {deadlocks[-1]["beijing_time"]}')

    # 死锁类型分类统计
    print(f'\n{"="*70}')
    print('【死锁类型分类】')
    print(f'{"="*70}')
    for k, v in stats['category_counts'].most_common():
        pct = v * 100 / len(deadlocks) if deadlocks else 0
        print(f'  {k}: {v} 次 ({pct:.1f}%)')

    print(f'\n{"="*70}')
    print('【事务类型分布】')
    print(f'{"="*70}')
    for k, v in Counter(stats['transactions']).most_common():
        print(f'  {k}: {v}')

    print(f'\n{"="*70}')
    print('【锁模式分布】')
    print(f'{"="*70}')
    lock_mode_desc = {
        'S': '共享锁（读操作）',
        'X': '排他锁（写操作）',
        'IX': '意向排他锁',
        'U': '更新锁',
        'SI': '共享意向锁',
        'SIX': '共享意向排他锁'
    }
    for k, v in Counter(stats['lock_modes']).most_common():
        desc = lock_mode_desc.get(k, k)
        print(f'  {k} ({desc}): {v}')

    print(f'\n{"="*70}')
    print('【受影响的表】')
    print(f'{"="*70}')
    for k, v in Counter(stats['tables']).most_common(10):
        print(f'  {k}: {v} 次')

    print(f'\n{"="*70}')
    print('【客户端应用程序】')
    print(f'{"="*70}')
    for k, v in Counter(stats['clients']).most_common(10):
        print(f'  {k}: {v} 次')

    print(f'\n{"="*70}')
    print('【等待资源类型】')
    print(f'{"="*70}')
    resource_type_desc = {
        'RID': '行锁（RID）',
        'KEY': '索引锁（KEY）',
        'PAGE': '页锁（PAGE）',
        'OBJECT': '对象锁（OBJECT）'
    }
    resource_types = []
    for r in stats['wait_resources']:
        if r.startswith('RID:'):
            resource_types.append('RID（行锁）')
        elif r.startswith('KEY:'):
            resource_types.append('KEY（索引锁）')
        elif r.startswith('PAGE:'):
            resource_types.append('PAGE（页锁）')
        elif r.startswith('OBJECT:'):
            resource_types.append('OBJECT（对象锁）')
        else:
            resource_types.append(r)
    for k, v in Counter(resource_types).most_common():
        print(f'  {k}: {v}')

    print(f'\n{"="*70}')
    print('【SQL语句类型分布】')
    print(f'{"="*70}')
    sql_types = [get_sql_type(sql) for sql in stats['sql_statements']]
    for k, v in Counter(sql_types).most_common():
        print(f'  {k}: {v}')


def print_detailed_analysis(stats, limit=20):
    """打印每个死锁的详细分析"""
    print(f'\n{"="*70}')
    print('【每个死锁详细分析】')
    print(f'{"="*70}')

    reports = stats['detailed_reports']
    total = len(reports)
    print(f'共 {total} 个死锁事件')

    # 按类别分组显示
    by_category = defaultdict(list)
    for r in reports:
        by_category[r['category']].append(r)

    for category, category_reports in by_category.items():
        print(f'\n{"─"*70}')
        print(f'◆ {category} 类型死锁（共 {len(category_reports)} 个）')
        print(f'{"─"*70}')

        for i, report in enumerate(category_reports[:limit], 1):
            print(f'\n┌─ 死锁 #{i} ───────────────────────────────────────────────')
            print(report['analysis'])
            print(f'└────────────────────────────────────────────────────────────')

            if i >= limit:
                remaining = len(category_reports) - limit
                if remaining > 0:
                    print(f'\n  ... 还有 {remaining} 个同类死锁未显示 ...')
                break


def generate_markdown_report(deadlocks, stats, limit=20):
    """生成 Markdown 格式的报告"""
    lines = []
    
    # 报告标题
    lines.append('# SQL Server 死锁分析报告\n')
    
    # 基本信息
    lines.append('**报告生成时间:** ' + datetime.now().strftime('%Y-%m-%d %H:%M:%S'))
    lines.append(f'**死锁总数:** {len(deadlocks)}')
    
    if deadlocks and deadlocks[0]['beijing_time'] and deadlocks[-1]['beijing_time']:
        lines.append(f'**时间范围（北京时间）:** {deadlocks[0]["beijing_time"]} ~ {deadlocks[-1]["beijing_time"]}')
    
    lines.append('\n---\n')
    
    # 执行摘要
    lines.append('## 一、执行摘要\n')
    
    # 主要死锁类型
    primary_category = stats['category_counts'].most_common(1)
    if primary_category:
        lines.append(f'- **主要死锁类型:** {primary_category[0][0]} ({primary_category[0][1]} 次)')
    
    # 热点表
    top_tables = Counter(stats['tables']).most_common(3)
    if top_tables:
        hot_tables = ', '.join([f'{t[0]}({t[1]}次)' for t in top_tables])
        lines.append(f'- **热点表:** {hot_tables}')
    
    lines.append('\n---\n')
    
    # 死锁类型分类
    lines.append('## 二、死锁类型分类\n')
    lines.append('| 死锁类型 | 数量 | 占比 |')
    lines.append('|----------|------|------|')
    for k, v in stats['category_counts'].most_common():
        pct = v * 100 / len(deadlocks) if deadlocks else 0
        lines.append(f'| {k} | {v} | {pct:.1f}% |')
    
    lines.append('\n')
    
    # 事务类型分布
    lines.append('## 三、事务类型分布\n')
    lines.append('| 事务类型 | 数量 |')
    lines.append('|----------|------|')
    for k, v in Counter(stats['transactions']).most_common():
        lines.append(f'| {k} | {v} |')
    
    lines.append('\n')
    
    # 锁模式分布
    lines.append('## 四、锁模式分布\n')
    lines.append('| 锁模式 | 说明 | 数量 |')
    lines.append('|--------|------|------|')
    lock_mode_desc = {
        'S': '共享锁（读操作）',
        'X': '排他锁（写操作）',
        'IX': '意向排他锁',
        'U': '更新锁',
        'SI': '共享意向锁',
        'SIX': '共享意向排他锁'
    }
    for k, v in Counter(stats['lock_modes']).most_common():
        desc = lock_mode_desc.get(k, k)
        lines.append(f'| {k} | {desc} | {v} |')
    
    lines.append('\n')
    
    # 受影响的表
    lines.append('## 五、受影响的表（Top 10）\n')
    lines.append('| 表名 | 出现次数 |')
    lines.append('|------|----------|')
    for k, v in Counter(stats['tables']).most_common(10):
        lines.append(f'| {k} | {v} |')
    
    lines.append('\n')
    
    # 客户端应用程序
    lines.append('## 六、客户端应用程序来源（Top 10）\n')
    lines.append('| 应用程序 | 出现次数 |')
    lines.append('|----------|----------|')
    for k, v in Counter(stats['clients']).most_common(10):
        lines.append(f'| {k} | {v} |')
    
    lines.append('\n')
    
    # 等待资源类型
    lines.append('## 七、等待资源类型\n')
    lines.append('| 资源类型 | 数量 | 占比 |')
    lines.append('|----------|------|------|')
    resource_type_desc = {
        'RID': '行锁（RID）',
        'KEY': '索引锁（KEY）',
        'PAGE': '页锁（PAGE）',
        'OBJECT': '对象锁（OBJECT）'
    }
    resource_types = []
    for r in stats['wait_resources']:
        if r.startswith('RID:'):
            resource_types.append('RID（行锁）')
        elif r.startswith('KEY:'):
            resource_types.append('KEY（索引锁）')
        elif r.startswith('PAGE:'):
            resource_types.append('PAGE（页锁）')
        elif r.startswith('OBJECT:'):
            resource_types.append('OBJECT（对象锁）')
        else:
            resource_types.append(r)
    
    resource_counts = Counter(resource_types)
    total_resources = sum(resource_counts.values())
    for k, v in resource_counts.most_common():
        pct = v * 100 / total_resources if total_resources else 0
        lines.append(f'| {k} | {v} | {pct:.1f}% |')
    
    lines.append('\n')
    
    # SQL语句类型分布
    lines.append('## 八、SQL语句类型分布\n')
    lines.append('| SQL类型 | 数量 |')
    lines.append('|---------|------|')
    sql_types = [get_sql_type(sql) for sql in stats['sql_statements']]
    for k, v in Counter(sql_types).most_common():
        lines.append(f'| {k} | {v} |')
    
    lines.append('\n---\n')
    
    # 详细分析
    lines.append('## 九、每个死锁详细分析\n')
    lines.append('本节对每个死锁事件进行详细分析，并按类型归类展示。\n')
    
    reports = stats['detailed_reports']
    by_category = defaultdict(list)
    for r in reports:
        by_category[r['category']].append(r)
    
    for category, category_reports in by_category.items():
        lines.append(f'### 9.{list(by_category.keys()).index(category) + 1} {category} 类型死锁（共 {len(category_reports)} 个）\n')
        lines.append('---\n')
        
        for i, report in enumerate(category_reports[:limit], 1):
            lines.append(f'#### 死锁 #{i}\n')
            lines.append(report['analysis'])
            lines.append('\n---\n')
            
            if i >= limit:
                remaining = len(category_reports) - limit
                if remaining > 0:
                    lines.append(f'*... 还有 {remaining} 个同类死锁未显示 ...*\n')
                break
    
    lines.append('\n---\n')
    lines.append('*报告由 SQL Server 死锁分析器生成*')
    
    return '\n'.join(lines)


def main():
    parser = argparse.ArgumentParser(description='SQL Server 死锁分析工具')
    parser.add_argument('csv_file', nargs='?', default=DEFAULT_CSV_PATH,
                        help=f'死锁CSV文件路径（默认: {DEFAULT_CSV_PATH})')
    parser.add_argument('--detail', '-d', action='store_true',
                        help='显示每个死锁的详细分析')
    parser.add_argument('--limit', '-l', type=int, default=20,
                        help='详细分析显示的死锁数量上限（默认: 20）')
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

    stats = analyze_all_deadlocks(deadlocks)

    # 输出到文件或屏幕
    if args.format == 'markdown':
        report = generate_markdown_report(deadlocks, stats, args.limit)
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

            # 重定向输出
            import sys as sys_module
            old_stdout = sys_module.stdout
            sys_module.stdout = output_buffer

            print_report(deadlocks, stats)
            if args.detail:
                print_detailed_analysis(stats, args.limit)

            sys_module.stdout = old_stdout

            with open(args.output, 'w', encoding='utf-8') as f:
                f.write(output_buffer.getvalue())

            print(f'报告已保存到: {args.output}')
        else:
            print_report(deadlocks, stats)
            if args.detail:
                print_detailed_analysis(stats, args.limit)


if __name__ == '__main__':
    main()