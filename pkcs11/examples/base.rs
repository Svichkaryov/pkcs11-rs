use std::{
    fs,
    io::{self, Write},
    path::Path,
};

use pkcs11::{
    error::{Error, Result},
    session::Session,
    types::{Attribute, AttributeType, ObjectClass, SecretPin, UserType},
};

mod common;

const DUMP_DIR: &str = "./tmp/dump_abon";

fn prompt_menu() -> io::Result<u32> {
    loop {
        println!("\nWhat do you want to do next?");
        println!("  1) Dump object's value to file");
        println!("  0) Exit");
        print!("> ");
        io::stdout().flush()?;
        

        let mut input = String::new();
        io::stdin().read_line(&mut input)?;

        match input.trim().parse::<u32>() {
            Ok(choice @ (1 | 0)) => return Ok(choice),
            _ => println!("Invalid choice, try again."),
        }
    }
}

fn prompt_label() -> io::Result<String> {
    print!("Enter object label: ");
    io::stdout().flush()?;
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    Ok(input.trim().to_owned())
}

fn dump_object_value(session: &Session, label: &str) -> Result<()> {
    let find_obj_template = vec![
        Attribute::Class(ObjectClass::DATA),
        Attribute::Label(label.to_owned()),
    ];

    let objects = session.find_objects(&find_obj_template).unwrap();
    if objects.is_empty() {
        println!("No object found with label {label:?}");
        return Ok(());
    }

    let attrs_types = &[
        AttributeType::APPLICATION,
        AttributeType::LABEL,
        AttributeType::VALUE,
    ];
    let attrs = session.get_attributes(objects[0], attrs_types).unwrap();

    let value = attrs.iter().find_map(|attr| match attr {
        Attribute::Value(value) => Some(value.clone()),
        _ => None,
    });

    let Some(value) = value else {
        println!("Object {label:?} has no VALUE attribute");
        return Ok(());
    };

    if !Path::new(DUMP_DIR).exists() {
        fs::create_dir_all(DUMP_DIR)
            .map_err(|e| Error::Module(format!("Failed to create dump dir: {e}")))?;
    }

    let file_path = Path::new(DUMP_DIR).join(format!("{label}.bin"));
    fs::write(&file_path, &value)
        .map_err(|e| Error::Module(format!("Failed to write dump file: {e}")))?;

    println!("Dumped {} bytes to {}", value.len(), file_path.display());
    Ok(())
}

fn main() -> Result<()> {
    let pkcs11 = common::get_pkcs11_module();

    let slots = pkcs11.get_slots_with_initialized_token()?;
    if slots.is_empty() {
        return Err(Error::Module("No slots available".to_owned()));
    }
    let slot = slots[0];
    println!(
        "Found {} slot(s). Using first slot: {:?}",
        slots.len(),
        slot
    );

    let session = pkcs11.open_ro_session(slot)?;
    let user_pin = SecretPin::new("12345678".into());
    session.login(UserType::User, Some(&user_pin))?;

    let all_data_objects = session.find_objects(&[]).unwrap();
    println!("All objects: {all_data_objects:?}");

    for object in all_data_objects {
        let attribute_types = vec![AttributeType::LABEL, AttributeType::CLASS];
        let attributes = session.get_attributes(object, &attribute_types)?;
        println!("Attributes for object {:?}: {:?}", object, attributes);
    }

    loop {
        match prompt_menu().expect("failed to read menu choice") {
            1 => {
                let label = prompt_label().expect("failed to read object's label");
                if let Err(e) = dump_object_value(&session, &label) {
                    eprintln!("Error dumping object: {e:?}");
                }
            }
            0 => break,
            _ => unreachable!(),
        }
    }

    Ok(())
}
