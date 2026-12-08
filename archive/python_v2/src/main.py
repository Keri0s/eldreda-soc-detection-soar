import os
from pathlib import Path
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

from src.parser import EveJsonParser
from src.knowledge import KnowledgeBase
from src.triage_agent import TriageAgent
from src.models import PriorityLevel, TriageStatus

def get_priority_color(priority: PriorityLevel) -> str:
    colors = {
        PriorityLevel.CRITICAL: "bold red",
        PriorityLevel.HIGH: "red",
        PriorityLevel.MEDIUM: "yellow",
        PriorityLevel.LOW: "cyan",
        PriorityLevel.INFO: "green",
    }
    return colors.get(priority, "white")

def get_verdict_color(verdict: TriageStatus) -> str:
    colors = {
        TriageStatus.TRUE_POSITIVE: "bold red",
        TriageStatus.FALSE_POSITIVE: "bold green",
        TriageStatus.BENIGN_PROBE: "cyan",
        TriageStatus.SUSPICIOUS: "yellow",
    }
    return colors.get(verdict, "white")

def main():
    console = Console()
    console.print(Panel.fit(
        "[bold cyan]Log Analyst - AI-Augmented SOC Triaging Engine[/bold cyan]\n"
        "[italic white]Agentic RAG + Autonomous Tool Calling with Local SLM (Qwen2.5)[/italic white]",
        border_style="cyan"
    ))

    # Đọc log mẫu
    log_file = Path("data/sample_eve.json")
    if not log_file.exists():
        console.print(f"[red]Lỗi: Không tìm thấy file {log_file}[/red]")
        return

    console.print(f"[green]✔ Đang nạp sự kiện từ {log_file}...[/green]")
    events = EveJsonParser.parse_file(log_file)
    console.print(f"[green]✔ Đã nạp thành công {len(events)} alerts.[/green]")

    # Khởi tạo Knowledge Base và Agent
    kb = KnowledgeBase()
    agent = TriageAgent(enable_tools=True)

    # Bảng kết quả tổng hợp
    table = Table(
        title="BẢNG KẾT QUẢ TRIAGING AN NINH MẠNG (AGENTIC TOOL CALLING)",
        show_header=True,
        header_style="bold magenta",
        expand=True
    )
    table.add_column("Flow ID", style="dim", width=8)
    table.add_column("Signature / Alert", width=26)
    table.add_column("Source IP", width=14)
    table.add_column("Verdict", justify="center", width=16)
    table.add_column("Priority", justify="center", width=10)
    table.add_column("Tools Invoked", style="magenta", width=25)
    table.add_column("MITRE", justify="center", width=8)
    table.add_column("Khuyến nghị hành động & Tóm tắt", width=38)

    console.print("\n[yellow]⏳ Đang chạy Agentic Triage qua từng cảnh báo (kèm điều tra tự động bằng Tool)...[/yellow]\n")

    for idx, evt in enumerate(events, start=1):
        console.print(f"[cyan]▶ Đang xử lý Alert #{idx}: [bold]{evt.alert.signature}[/bold] (Flow ID: {evt.flow_id})...[/cyan]")
        enriched_ctx = kb.enrich(evt)
        verdict = agent.analyze(enriched_ctx)

        p_color = get_priority_color(verdict.priority)
        v_color = get_verdict_color(verdict.verdict)
        
        tools_str = "\n".join(f"• {t}" for t in verdict.tools_invoked) if verdict.tools_invoked else "[dim]None[/dim]"
        recommendation_str = f"[bold]{verdict.summary}[/bold]\n[dim]➜ {verdict.recommended_action}[/dim]"

        table.add_row(
            str(verdict.event_flow_id),
            verdict.signature_name,
            evt.src_ip,
            f"[{v_color}]{verdict.verdict.value}[/{v_color}]",
            f"[{p_color}]{verdict.priority.value}[/{p_color}]",
            tools_str,
            verdict.mitre_technique or "-",
            recommendation_str
        )

    console.print("\n")
    console.print(table)
    console.print("\n[bold green]✔ Quá trình Agentic Triaging hoàn tất thành công![/bold green]\n")

if __name__ == "__main__":
    main()
