use password_manager::{Vault, VaultStore};
use std::io::{self, Write};

fn main() {
    // Load existing vaults from /vaults directory
    let mut vault_store = VaultStore::new();
    if let Err(err) = vault_store.load_all() {
        eprintln!("warning: failed to load vaults: {}", err);
    }

    println!("Password Manager");
    println!("1. create a vault");
    println!("2. access a vault");
    println!("3. delete a vault");
    print!("choice: ");
    io::stdout().flush().unwrap();

    let mut choice = String::new();
    io::stdin()
        .read_line(&mut choice)
        .expect("failed to read choice");

    match choice.trim() {
        "1" => create_vault(&mut vault_store),
        "2" => {
            if let Err(err) = access_vault(&mut vault_store) {
                println!("failed to access vault: {}", err);
            }
        }
        "3" => {
            if let Err(err) = delete_vault(&mut vault_store) {
                println!("failed to delete vault: {}", err);
            }
        }
        _ => println!("invalid option"),
    }
}

fn create_vault(store: &mut VaultStore) {
    print!("name for the vault: ");
    io::stdout().flush().unwrap();
    let mut name: String = String::new();
    io::stdin()
        .read_line(&mut name)
        .expect("failed to read vault name");

    print!("master password for the vault: ");
    io::stdout().flush().unwrap();
    let mut master_password: String = String::new();
    io::stdin()
        .read_line(&mut master_password)
        .expect("failed to read vault master password");

    let name = name.trim().to_string();
    let master_password = master_password.trim().to_string();

    let vault = match Vault::new(name.clone(), master_password.clone()) {
        Ok(vault) => vault,
        Err(err) => {
            println!("failed to hash master password for \"{}\": {}", name, err);
            return;
        }
    };
    store.add_vault(vault);

    match store.persist_vault(&name) {
        Ok(()) => println!("vault \"{}\" created successfully", name),
        Err(err) => println!("failed to persist vault \"{}\": {}", name, err),
    }
}

fn access_vault(store: &mut VaultStore) -> io::Result<()> {
    if let Some(chosen_name) = select_and_verify_vault(
        store,
        "no vaults available. create one first.",
        "select vault by number: ",
    )? {
        println!("vault \"{}\" unlocked!", chosen_name);
    }
    Ok(())
}

fn delete_vault(store: &mut VaultStore) -> io::Result<()> {
    if let Some(chosen_name) = select_and_verify_vault(
        store,
        "no vaults available to delete.",
        "select vault to delete by number: ",
    )? {
        store.remove_vault(&chosen_name)?;
        println!("vault \"{}\" deleted.", chosen_name);
    }
    Ok(())
}

fn select_and_verify_vault(
    store: &mut VaultStore,
    empty_message: &str,
    selection_prompt: &str,
) -> io::Result<Option<String>> {
    if store.is_empty() {
        println!("{}", empty_message);
        return Ok(None);
    }
    let names = store.vault_names();
    println!("Available vaults:");
    for (idx, vault_name) in names.iter().enumerate() {
        println!("{}: {}", idx + 1, vault_name);
    }
    print!("{}", selection_prompt);
    io::stdout().flush()?;

    let mut raw_selection = String::new();
    io::stdin().read_line(&mut raw_selection)?;
    let selection = raw_selection.trim();
    let index = match selection.parse::<usize>() {
        Ok(idx) if idx >= 1 && idx <= names.len() => idx,
        _ => {
            println!("invalid selection \"{}\"", selection);
            return Ok(None);
        }
    };

    let chosen_name = names[index - 1].clone();
    if store.get_vault(&chosen_name).is_none() {
        if let Err(err) = store.load_vault(&chosen_name) {
            println!("failed to load vault \"{}\": {}", chosen_name, err);
            return Ok(None);
        }
    }
    let vault = match store.get_vault(&chosen_name) {
        Some(vault) => vault,
        None => {
            println!("vault \"{}\" could not be accessed", chosen_name);
            return Ok(None);
        }
    };

    print!("master password: ");
    io::stdout().flush()?;
    let mut candidate = String::new();
    io::stdin().read_line(&mut candidate)?;
    if vault.verify_master_password(candidate.trim()) {
        Ok(Some(chosen_name))
    } else {
        println!("invalid master password for \"{}\"", chosen_name);
        Ok(None)
    }
}
