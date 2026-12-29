//! Platform disk helpers (`agent/disk_darwin.go`, `agent/disk_other.go`).

/// Parse `diskutil info -plist` output and extract the whole physical disk
/// backing the first APFS physical store (`disk5s2` -> `disk5`).
#[allow(dead_code)]
pub fn parse_apfs_physical_disk(xml: &str) -> Result<String, String> {
    let value = plist::Value::from_reader_xml(xml.as_bytes())
        .map_err(|err| format!("invalid plist: {err}"))?;
    let Some(dict) = value.as_dictionary() else {
        return Ok(String::new());
    };
    let Some(stores) = dict
        .get("APFSPhysicalStores")
        .and_then(plist::Value::as_array)
    else {
        return Ok(String::new());
    };
    let Some(first) = stores.first().and_then(plist::Value::as_dictionary) else {
        return Ok(String::new());
    };
    let Some(store) = first
        .get("APFSPhysicalStore")
        .and_then(plist::Value::as_string)
    else {
        return Ok(String::new());
    };
    let rest = store.strip_prefix("disk").unwrap_or("");
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        Ok(String::new())
    } else {
        Ok(format!("disk{digits}"))
    }
}

#[allow(dead_code)]
#[cfg(target_os = "macos")]
pub fn diskutil_physical_disk(device: &str) -> String {
    if !device.starts_with('/') {
        return String::new();
    }
    let handle = match duct::cmd("diskutil", &["info", "-plist", device])
        .stdout_capture()
        .stderr_null()
        .unchecked()
        .start()
    {
        Ok(handle) => handle,
        Err(_) => return String::new(),
    };
    let output = match handle.wait_timeout(std::time::Duration::from_secs(15)) {
        Ok(Some(output)) => output.clone(),
        _ => {
            let _ = handle.kill();
            match handle.wait() {
                Ok(output) => output.clone(),
                Err(_) => return String::new(),
            }
        }
    };
    parse_apfs_physical_disk(&String::from_utf8_lossy(&output.stdout)).unwrap_or_default()
}

#[cfg(not(target_os = "macos"))]
#[allow(dead_code)]
pub fn diskutil_physical_disk(_device: &str) -> String {
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apfs_plist(container: &str, stores: &[&str]) -> String {
        let mut body = String::from(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict><key>APFSContainerReference</key><string>",
        );
        body.push_str(container);
        body.push_str("</string><key>APFSPhysicalStores</key><array>");
        for store in stores {
            body.push_str("<dict><key>APFSPhysicalStore</key><string>");
            body.push_str(store);
            body.push_str("</string></dict>");
        }
        body.push_str("</array><key>FilesystemType</key><string>apfs</string></dict></plist>");
        body
    }

    #[test]
    fn parses_apfs_physical_store() {
        assert_eq!(
            parse_apfs_physical_disk(&apfs_plist("disk6", &["disk5s2"])).unwrap(),
            "disk5"
        );
        assert_eq!(
            parse_apfs_physical_disk(&apfs_plist("disk6", &["disk5"])).unwrap(),
            "disk5"
        );
        assert_eq!(
            parse_apfs_physical_disk(&apfs_plist("disk13", &["disk12s2", "disk3s2"])).unwrap(),
            "disk12"
        );
        assert_eq!(
            parse_apfs_physical_disk(&apfs_plist("disk6", &[])).unwrap(),
            ""
        );
        assert_eq!(
            parse_apfs_physical_disk(&apfs_plist("disk6", &["bogus"])).unwrap(),
            ""
        );
        let hfs = "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>FilesystemType</key><string>hfs</string></dict></plist>";
        assert_eq!(parse_apfs_physical_disk(hfs).unwrap(), "");
        assert!(parse_apfs_physical_disk("not a plist").is_err());
    }
}
