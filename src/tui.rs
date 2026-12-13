//! Terminal dashboard (ratatui + crossterm).
//!
//! Tabs: `1` Processes, `2` Events, `3` System. Navigation: `j`/`k`
//! or arrows move, `Enter` follows the highlighted pid (sets
//! `tracing::SELECTED`), `f` toggles "followed pid only" filtering,
//! `q` quits. The monitor refreshes ~4×/s from the shared state.
//!
//! The terminal is always restored on exit (raw mode off, alternate
//! screen left, cursor shown) — including on panic via a hook.

use crate::state::{SharedState, StateView};
use crate::{fmt_bytes, fmt_rate};
use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState, Tabs},
    Terminal,
};
use std::io::{self, Stdout};
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Processes,
    Events,
    System,
}

struct App {
    tab: Tab,
    proc_state: TableState,
    event_state: TableState,
    follow_only: bool,
}

impl App {
    fn new() -> Self {
        Self {
            tab: Tab::Processes,
            proc_state: TableState::default(),
            event_state: TableState::default(),
            follow_only: false,
        }
    }
}

/// Run the TUI against `shared`. Returns when the user quits (`q`)
/// or the terminal closes. Restores the terminal before returning.
pub fn run(shared: SharedState) -> io::Result<()> {
    let restore = TerminalRestore::install();
    let result = run_inner(shared);
    restore.restore();
    result
}

fn run_inner(shared: SharedState) -> io::Result<()> {
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    enable_raw_mode()?;

    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;

    let mut app = App::new();
    loop {
        let view = shared.read().map(|s| s.view()).unwrap_or_else(|_| {
            crate::state::ServerState::new().view()
        });
        terminal.draw(|f| draw(f, &mut app, &view))?;

        if event::poll(Duration::from_millis(250))? {
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                match key.code {
                    KeyCode::Char('q') | KeyCode::Esc => break,
                    KeyCode::Char('1') => app.tab = Tab::Processes,
                    KeyCode::Char('2') => app.tab = Tab::Events,
                    KeyCode::Char('3') => app.tab = Tab::System,
                    KeyCode::Char('f') => app.follow_only = !app.follow_only,
                    KeyCode::Char('j') | KeyCode::Down => move_selection(&mut app, 1, &view),
                    KeyCode::Char('k') | KeyCode::Up => move_selection(&mut app, -1, &view),
                    KeyCode::Enter => {
                        if let Some(pid) = highlighted_pid(&app, &view) {
                            let next = if pid == view.selected_pid { 0 } else { pid };
                            crate::tracing::SELECTED
                                .store(next, std::sync::atomic::Ordering::Relaxed);
                            if let Ok(mut s) = shared.write() {
                                s.selected_pid = next;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    Ok(())
}

fn visible_processes<'a>(view: &'a StateView, follow_only: bool) -> Vec<&'a crate::state::ProcessView> {
    view.processes
        .iter()
        .filter(|p| !follow_only || p.pid == view.selected_pid)
        .collect()
}

fn visible_events<'a>(view: &'a StateView, follow_only: bool) -> Vec<&'a crate::state::EventView> {
    view.events
        .iter()
        .filter(|e| !follow_only || e.pid == view.selected_pid)
        .collect()
}

fn move_selection(app: &mut App, delta: i32, view: &StateView) {
    match app.tab {
        Tab::Processes => {
            let len = visible_processes(view, app.follow_only).len();
            let cur = app.proc_state.selected().unwrap_or(0) as i32;
            let next = (cur + delta).clamp(0, len.saturating_sub(1) as i32);
            app.proc_state.select(Some(next as usize));
        }
        Tab::Events => {
            let len = visible_events(view, app.follow_only).len();
            let cur = app.event_state.selected().unwrap_or(0) as i32;
            let next = (cur + delta).clamp(0, len.saturating_sub(1) as i32);
            app.event_state.select(Some(next as usize));
        }
        Tab::System => {}
    }
}

fn highlighted_pid(app: &App, view: &StateView) -> Option<u32> {
    match app.tab {
        Tab::Processes => {
            let idx = app.proc_state.selected()?;
            visible_processes(view, app.follow_only).get(idx).map(|p| p.pid)
        }
        Tab::Events => {
            let idx = app.event_state.selected()?;
            visible_events(view, app.follow_only).get(idx).map(|p| p.pid).filter(|&p| p != 0)
        }
        Tab::System => None,
    }
}

fn draw(f: &mut ratatui::Frame, app: &mut App, view: &StateView) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(0),
            Constraint::Length(2),
        ])
        .split(f.area());

    // Header: title + live badges.
    let header = format!(
        "Trace • Linux server  |  CPU {}  MEM {}  LOAD {:.2}  |  {}  |  following: {}  |  events: {} (+fw){}  |  {}",
        view.cpu_percent.map(|v| format!("{v:.1}%")).unwrap_or_else(|| "—".into()),
        format!("{:.1}%", view.mem_used_frac),
        view.loadavg_1m,
        if view.elevated { "root" } else { "unprivileged" },
        if view.selected_pid == 0 {
            "—".to_string()
        } else {
            format!("{}", view.selected_pid)
        },
        view.total_events,
        if view.dropped > 0 { format!(" dropped:{}", view.dropped) } else { String::new() },
        view.status.join(" · "),
    );
    f.render_widget(
        Paragraph::new(header)
            .block(Block::default().borders(Borders::ALL).title("trace-linux-server")),
        chunks[0],
    );

    match app.tab {
        Tab::Processes => draw_processes(f, app, view, chunks[1]),
        Tab::Events => draw_events(f, app, view, chunks[1]),
        Tab::System => draw_system(f, app, view, chunks[1]),
    }

    // Footer: key hints + tab bar.
    let titles = ["1 Processes", "2 Events", "3 System"];
    let selected = match app.tab {
        Tab::Processes => 0,
        Tab::Events => 1,
        Tab::System => 2,
    };
    let tabs = Tabs::new(titles)
        .select(selected)
        .block(Block::default().borders(Borders::ALL).title("view  (j/k move · Enter follow · f filter-to-followed · q quit)"))
        .highlight_style(Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD));
    f.render_widget(tabs, chunks[2]);
}

fn draw_processes(f: &mut ratatui::Frame, app: &mut App, view: &StateView, area: ratatui::layout::Rect) {
    let procs = visible_processes(view, app.follow_only);
    let rows: Vec<Row> = procs
        .iter()
        .map(|p| {
            Row::new(vec![
                Cell::from(p.pid.to_string()),
                Cell::from(p.comm.clone()),
                Cell::from(p.scope),
                Cell::from(format!("{:.1}", p.cpu_percent)),
                Cell::from(fmt_bytes(p.rss_bytes)),
                Cell::from(p.nice.to_string()),
                Cell::from(p.state.to_string()),
                Cell::from(p.ppid.to_string()),
                Cell::from(p.uid.map(|u| u.to_string()).unwrap_or_else(|| "—".into())),
            ])
        })
        .collect();
    let table = Table::new(
        rows,
        [
            Constraint::Length(8),
            Constraint::Min(18),
            Constraint::Length(8),
            Constraint::Length(8),
            Constraint::Length(11),
            Constraint::Length(7),
            Constraint::Length(7),
            Constraint::Length(8),
            Constraint::Length(7),
        ],
    )
    .header(
        Row::new(["PID", "Process", "Scope", "%CPU", "RSS", "Nice", "State", "PPID", "UID"])
            .style(Style::default().fg(Color::DarkGray).add_modifier(Modifier::BOLD)),
    )
    .row_highlight_style(Style::default().bg(Color::DarkGray).add_modifier(Modifier::BOLD))
    .block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!("Processes ({}) — Enter follows pid", procs.len())),
    );
    f.render_stateful_widget(table, area, &mut app.proc_state);
}

fn draw_events(f: &mut ratatui::Frame, app: &mut App, view: &StateView, area: ratatui::layout::Rect) {
    let events = visible_events(view, app.follow_only);
    let rows: Vec<Row> = events
        .iter()
        .map(|e| {
            Row::new(vec![
                Cell::from(e.stamp.clone()),
                Cell::from(e.kind.clone()),
                Cell::from(e.app.clone()),
                Cell::from(e.pid.to_string()),
                Cell::from(e.op.clone()),
                Cell::from(e.target.clone()),
                Cell::from(e.result.clone()),
            ])
        })
        .collect();
    let table = Table::new(
        rows,
        [
            Constraint::Length(14),
            Constraint::Length(9),
            Constraint::Min(14),
            Constraint::Length(8),
            Constraint::Length(14),
            Constraint::Min(24),
            Constraint::Length(10),
        ],
    )
    .header(
        Row::new(["Time", "Kind", "Process", "PID", "Operation", "Target", "Result"])
            .style(Style::default().fg(Color::DarkGray).add_modifier(Modifier::BOLD)),
    )
    .row_highlight_style(Style::default().bg(Color::DarkGray).add_modifier(Modifier::BOLD))
    .block(Block::default().borders(Borders::ALL).title(format!("Events ({})", events.len())));
    f.render_stateful_widget(table, area, &mut app.event_state);

    // Detail pane for the highlighted event.
    if let Some(idx) = app.event_state.selected() {
        if let Some(e) = events.get(idx) {
            if !e.detail.is_empty() {
                let detail_area = ratatui::layout::Rect {
                    x: area.x,
                    y: area.y + area.height.saturating_sub(6),
                    width: area.width,
                    height: 6.min(area.height),
                };
                f.render_widget(
                    Paragraph::new(e.detail.clone()).block(
                        Block::default()
                            .borders(Borders::ALL)
                            .title(format!("{} {} — {}", e.kind, e.op, e.target)),
                    ),
                    detail_area,
                );
            }
        }
    }
}

fn draw_system(f: &mut ratatui::Frame, _app: &App, view: &StateView, area: ratatui::layout::Rect) {
    let mut lines: Vec<Line> = Vec::new();
    lines.push(Line::from(Span::styled("CPU", Style::default().add_modifier(Modifier::BOLD))));
    lines.push(Line::from(format!(
        "  total: {}   cores: {}",
        view.cpu_percent.map(|v| format!("{v:.1}%")).unwrap_or_else(|| "—".into()),
        view.core_count
    )));
    for (i, v) in view.per_core_percent.iter().enumerate() {
        let pct = v.map(|x| format!("{x:.1}%")).unwrap_or_else(|| "—".into());
        lines.push(Line::from(format!("  core {i}: {pct}")));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled("Memory", Style::default().add_modifier(Modifier::BOLD))));
    lines.push(Line::from(format!(
        "  used: {} / {} ({:.1}%)",
        fmt_bytes(view.mem_used_bytes),
        fmt_bytes(view.mem_total_bytes),
        view.mem_used_frac
    )));
    if view.swap_total_bytes > 0 {
        lines.push(Line::from(format!(
            "  swap: {} / {} ({:.1}%)",
            fmt_bytes(view.swap_used_bytes),
            fmt_bytes(view.swap_total_bytes),
            view.swap_used_frac
        )));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled("Disk", Style::default().add_modifier(Modifier::BOLD))));
    lines.push(Line::from(format!(
        "  read {}  write {}",
        fmt_rate(view.disk_read_bps),
        fmt_rate(view.disk_write_bps)
    )));
    for d in &view.disks {
        lines.push(Line::from(format!(
            "  {}: {} / {} ({:.0}%)",
            d.path,
            fmt_bytes(d.used_bytes),
            fmt_bytes(d.total_bytes),
            d.used_frac * 100.0
        )));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled("Load / uptime", Style::default().add_modifier(Modifier::BOLD))));
    lines.push(Line::from(format!(
        "  loadavg {:.2} / {:.2} / {:.2}   uptime {}s",
        view.loadavg_1m, view.loadavg_5m, view.loadavg_15m, view.uptime_secs as u64
    )));
    if let Some(g) = &view.gpu {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled("GPU", Style::default().add_modifier(Modifier::BOLD))));
        lines.push(Line::from(format!(
            "  {}  util {:.0}%  mem {:.0}%  VRAM {:.0}/{:.0} MiB{}",
            g.name,
            g.util_gpu,
            g.util_mem,
            g.vram_used_mib,
            g.vram_total_mib,
            if g.temp_c > 0.0 { format!("  {:.0}°C", g.temp_c) } else { String::new() }
        )));
    }
    f.render_widget(
        Paragraph::new(lines).block(Block::default().borders(Borders::ALL).title("System")),
        area,
    );
}

struct TerminalRestore;

impl TerminalRestore {
    fn install() -> Self {
        let previous_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let _ = disable_raw_mode();
            let mut out = io::stdout();
            let _ = execute!(out, LeaveAlternateScreen);
            previous_hook(info);
        }));
        Self
    }
    fn restore(self) {
        let _ = disable_raw_mode();
        let mut out: Stdout = io::stdout();
        let _ = execute!(out, LeaveAlternateScreen);
    }
}
