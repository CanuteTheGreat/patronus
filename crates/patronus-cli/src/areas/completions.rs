// area-order: 36
//! `patronus completions SHELL`: the completion script for bash, zsh or fish, made from the command
//! tree of this build (registered by build.rs). The packaged copies in
//! `gentoo/net-firewall/patronus/files/` are checked against this output by a test.

use crate::help::H;
use crate::Ctx;
use clap::{Command, Subcommand};

#[derive(Subcommand)]
pub enum Cmd {
    /// Print the shell completion script
    Completions {
        /// bash, zsh or fish
        #[arg(value_parser = ["bash", "zsh", "fish"])]
        shell: String,
    },
}

/// A command path with its visible subcommands (name, text) and its options.
type Node = (String, Vec<(String, String)>, Vec<String>);

/// Every command path (`""`, `"guest"`, `"guest set"`) with its visible subcommands and options.
fn nodes(root: &Command) -> Vec<Node> {
    fn walk(c: &Command, path: String, out: &mut Vec<Node>) {
        let subs: Vec<(String, String)> = c
            .get_subcommands()
            .filter(|s| !s.is_hide_set() && s.get_name() != "help")
            .map(|s| {
                (
                    s.get_name().to_string(),
                    s.get_about().map(|a| a.to_string()).unwrap_or_default(),
                )
            })
            .collect();
        let mut opts: Vec<String> = Vec::new();
        for a in c.get_arguments().filter(|a| !a.is_hide_set() && !a.is_positional()) {
            if let Some(l) = a.get_long() {
                opts.push(format!("--{l}"));
            }
            if let Some(s) = a.get_short() {
                opts.push(format!("-{s}"));
            }
        }
        out.push((path.clone(), subs, opts));
        for s in c.get_subcommands().filter(|s| s.get_name() != "help") {
            let p = if path.is_empty() {
                s.get_name().to_string()
            } else {
                format!("{path} {}", s.get_name())
            };
            walk(s, p, out);
        }
    }
    let mut r = root.clone();
    r.build();
    let mut out = Vec::new();
    walk(&r, String::new(), &mut out);
    out
}

pub fn bash(root: &Command) -> String {
    let nodes = nodes(root);
    let mut s = String::from(
        "# bash completion for patronus (made by `patronus completions bash`)\n_patronus() {\n    local cur=\"${COMP_WORDS[COMP_CWORD]}\" node=\"\" w i words=\"\"\n    for ((i = 1; i < COMP_CWORD; i++)); do\n        w=\"${COMP_WORDS[i]}\"\n        case \"$node/$w\" in\n",
    );
    // navigation: "<parent>/<word>" -> new node (paths use spaces inside the node name)
    for n in nodes.iter().filter(|n| !n.0.is_empty()) {
        let (parent, word) = match n.0.rsplit_once(' ') {
            Some((p, w)) => (p.to_string(), w.to_string()),
            None => (String::new(), n.0.clone()),
        };
        s.push_str(&format!("            \"{parent}/{word}\") node=\"{}\" ;;\n", n.0));
    }
    s.push_str("        esac\n    done\n    case \"$node\" in\n");
    for (path, subs, opts) in &nodes {
        let mut w: Vec<String> = subs.iter().map(|x| x.0.clone()).collect();
        w.extend(opts.iter().cloned());
        w.push("--help".into());
        w.sort();
        w.dedup();
        s.push_str(&format!("        \"{path}\") words=\"{}\" ;;\n", w.join(" ")));
    }
    s.push_str("    esac\n    COMPREPLY=($(compgen -W \"$words\" -- \"$cur\"))\n}\ncomplete -F _patronus patronus\n");
    s
}

pub fn zsh(root: &Command) -> String {
    format!(
        "# zsh completion for patronus (made by `patronus completions zsh`)\nautoload -U +X bashcompinit && bashcompinit\n{}",
        bash(root)
    )
}

pub fn fish(root: &Command) -> String {
    let mut s = String::from("# fish completion for patronus (made by `patronus completions fish`)\ncomplete -c patronus -f\n");
    for (path, subs, opts) in nodes(root) {
        let words: Vec<&str> = path.split(' ').filter(|w| !w.is_empty()).collect();
        let cond = if words.is_empty() {
            "__fish_use_subcommand".to_string()
        } else {
            words
                .iter()
                .map(|w| format!("__fish_seen_subcommand_from {w}"))
                .collect::<Vec<_>>()
                .join("; and ")
        };
        for (name, about) in subs {
            let about = about.replace('\'', "");
            s.push_str(&format!("complete -c patronus -n '{cond}' -a '{name}' -d '{about}'\n"));
        }
        for o in opts {
            if let Some(l) = o.strip_prefix("--") {
                s.push_str(&format!("complete -c patronus -n '{cond}' -l {l}\n"));
            } else if let Some(c) = o.strip_prefix('-') {
                s.push_str(&format!("complete -c patronus -n '{cond}' -s {c}\n"));
            }
        }
    }
    s
}

pub async fn run(cmd: Cmd, _ctx: Ctx) -> anyhow::Result<()> {
    match cmd {
        Cmd::Completions { shell } => {
            let root = crate::help::command();
            let text = match shell.as_str() {
                "bash" => bash(&root),
                "zsh" => zsh(&root),
                _ => fish(&root),
            };
            print!("{text}");
        }
    }
    Ok(())
}

/// Help texts and examples of this area's commands (see src/help.rs).
pub const HELP: &[H] = &[H(
    "completions",
    crate::help::ROUTER,
    "Print the shell completion script",
    "patronus completions bash > /etc/bash_completion.d/patronus",
)];
