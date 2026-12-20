mod cli;
mod commands;

use anyhow::{anyhow, Ok, Result};
use clap::Parser;
use cli::{Cli, Commands};
use envseal::utils;
use utils::git;

fn main() -> Result<std::process::ExitCode> {
    let cli = Cli::parse();
    let global = cli.global;
    let pref = cli.env.as_deref().filter(|s| !s.is_empty());
    let allow_env = !cli.no_env;

    if global && pref.is_some() {
        return Err(anyhow!(
            "Conflict: Cannot use --env with --global.\n\
             UseCase: The global vault uses 'Tags' to manage environments (e.g., 'envseal -G -t prod get KEY'), \
             whereas --env is strictly for managing multiple local files like .prod.envseal."
        ));
    }

    if global {
        match &cli.command {
            Commands::Run { overrides, .. }
            | Commands::Load { overrides, .. }
            | Commands::Export { overrides, .. } => {
                if overrides.is_active() {
                    return Err(anyhow!(
                            "Conflict: Cannot use --override or --with-global when operating directly on the global (-G / --global) vault."
                        ));
                }
                if overrides.global_group.is_some() || overrides.global_tag.is_some() {
                    return Err(anyhow!(
                            "Conflict: Use --group and --tag instead of --global-group and --global-tag while using -G / --global is set."
                        ));
                }
            }
            _ => {}
        }
    }

    if let Some(name) = pref {
        if !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(anyhow!(
                "Invalid environment name: '{}'. Only alphanumeric characters, dashes, and underscores are allowed.",
                name
            ));
        }
    }

    match cli.command {
        Commands::Run {
            group,
            tag,
            cmd_args,
            token,
            clear,
            overrides,
        } => {
            let code = commands::run::cmd_run(
                group.as_deref(),
                tag.as_deref(),
                token.as_deref(),
                cmd_args.as_ref(),
                global,
                pref,
                allow_env,
                clear,
                &overrides,
            )?;
            return Ok(std::process::ExitCode::from(code));
        }
        Commands::Init {
            local,
            git,
            recipient,
        } => commands::init::cmd_init(local, global, pref, git, recipient)?,
        Commands::Set {
            group,
            tag,
            key,
            file,
            env_var,
        } => commands::set::cmd_set(
            group.as_deref(),
            tag.as_deref(),
            &key,
            file.as_deref(),
            env_var.as_deref(),
            global,
            pref,
            allow_env,
        )?,
        Commands::Get {
            group,
            tag,
            key,
            token,
            out,
        } => commands::get::cmd_get(
            group.as_deref(),
            tag.as_deref(),
            &key,
            token.as_deref(),
            global,
            pref,
            out.as_deref(),
            allow_env,
        )?,
        Commands::Load {
            group,
            tag,
            keys,
            token,
            overrides,
        } => commands::load::cmd_load(
            group.as_deref(),
            tag.as_deref(),
            keys.iter().map(|s| s.as_str()).collect(),
            token.as_deref(),
            global,
            pref,
            allow_env,
            &overrides,
        )?,
        Commands::Remove {
            group,
            tag,
            key,
            force,
        } => commands::remove::cmd_remove(
            group.as_deref(),
            tag.as_deref(),
            key.as_deref(),
            global,
            pref,
            force,
            allow_env,
        )?,
        Commands::List {
            group,
            tag,
            groups,
            tags,
        } => {
            commands::list::cmd_list(group.as_deref(), tag.as_deref(), groups, tags, global, pref)?
        }
        Commands::Import { group, tag, path } => commands::import::cmd_import(
            group.as_deref(),
            tag.as_deref(),
            &path,
            global,
            pref,
            allow_env,
        )?,
        Commands::Export {
            group,
            tag,
            keys,
            output_path,
            token,
            overrides,
        } => commands::export::cmd_export(
            group.as_deref(),
            tag.as_deref(),
            keys.iter().map(|s| s.as_str()).collect(),
            token.as_deref(),
            global,
            pref,
            &output_path,
            allow_env,
            &overrides,
        )?,
        Commands::Link { group } => commands::link::cmd_link(&group, global, pref, allow_env)?,
        Commands::Token {
            group,
            tag,
            name,
            desc,
            out,
            keys,
            exp,
        } => commands::token::cmd_token(
            group.as_deref(),
            tag.as_deref(),
            name.as_str(),
            desc.as_deref(),
            out.as_ref(),
            keys,
            exp,
            global,
            pref,
            allow_env,
        )?,
        Commands::Rotate => commands::rotate::cmd_rotate(global, pref, allow_env)?,
        Commands::Clear => commands::clear::cmd_clear(global, pref)?,
        Commands::Merge {
            base,
            ours,
            theirs,
            strategy,
        } => commands::merge::cmd_merge(&base, &ours, &theirs, &strategy)?,
        Commands::GitSetup { init } => {
            git::sync_repo_git_conf(init)?;
            eprintln!("git configuration successful.");
        }
        Commands::Recipient { action } => match action {
            cli::RecipientCommands::Identity => {
                commands::recipient::cmd_identity()?;
            }
            cli::RecipientCommands::Add { target } => {
                commands::recipient::cmd_add(&target, global, pref, allow_env)?;
            }
            cli::RecipientCommands::List => {
                commands::recipient::cmd_list(global, pref)?;
            }
            cli::RecipientCommands::Remove { target } => {
                commands::recipient::cmd_remove(&target, global, pref, allow_env)?;
            }
        },
        Commands::Edit { group, tag } => {
            commands::edit::cmd_edit(group.as_deref(), tag.as_deref(), global, pref, allow_env)?;
        }
    }

    Ok(std::process::ExitCode::SUCCESS)
}
