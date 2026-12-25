//! Pure in-memory [`RegistryStore`] adapter for deterministic Zone A/B tests.

use super::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedWrite {
    pub key: String,
    pub value: Option<String>,
    pub data: RegData,
    pub view: RegView,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedDelete {
    pub key: String,
    pub value: Option<String>,
    pub view: RegView,
}

#[derive(Debug, Default, Clone)]
struct StoredKey {
    display_path: String,
    default_value: Option<RegData>,
    values: BTreeMap<String, (String, RegData)>,
}

#[derive(Debug, Default)]
struct InMemoryState {
    keys: BTreeMap<String, StoredKey>,
    read_errors: Vec<(String, String)>,
    write_errors: Vec<(String, String)>,
    delete_errors: Vec<(String, String)>,
    export_errors: Vec<(String, String)>,
    sticky_writes: Vec<(String, Option<String>)>,
    sticky_deletes: Vec<(String, Option<String>)>,
    verify_read_error: Option<String>,
    mutated_since_verify_arm: bool,
    writes: Vec<RecordedWrite>,
    deletes: Vec<RecordedDelete>,
    exports: Vec<String>,
}

impl InMemoryState {
    fn prepare_read(&self, key: &str, view: RegView) -> Result<String, String> {
        let (lookup, _) = InMemoryRegistryStore::canonical_key(key, view);
        if self.mutated_since_verify_arm
            && let Some(ref err) = self.verify_read_error
        {
            return Err(err.clone());
        }
        InMemoryRegistryStore::check_error(&self.read_errors, &lookup)?;
        Ok(lookup)
    }
}

/// Pure in-memory [`RegistryStore`] for deterministic Zone A/B tests.
#[derive(Clone, Default)]
pub struct InMemoryRegistryStore {
    state: Arc<Mutex<InMemoryState>>,
}

impl InMemoryRegistryStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn canonical_key(key: &str, view: RegView) -> (String, String) {
        let display = resolve_view_path(key, view);
        (display.to_lowercase(), display)
    }

    fn ensure_key<'a>(st: &'a mut InMemoryState, key: &str, view: RegView) -> &'a mut StoredKey {
        let (lookup, display) = Self::canonical_key(key, view);
        st.keys.entry(lookup).or_insert_with(|| StoredKey {
            display_path: display,
            default_value: None,
            values: BTreeMap::new(),
        })
    }

    pub fn create_key(&self, key: &str, view: RegView) {
        Self::ensure_key(&mut self.state.lock().unwrap(), key, view);
    }

    pub fn insert_value(&self, key: &str, name: &str, data: RegData, view: RegView) {
        let mut st = self.state.lock().unwrap();
        Self::ensure_key(&mut st, key, view)
            .values
            .insert(name.to_lowercase(), (name.to_string(), data));
    }

    pub fn insert_default(&self, key: &str, data: RegData, view: RegView) {
        let mut st = self.state.lock().unwrap();
        Self::ensure_key(&mut st, key, view).default_value = Some(data);
    }

    pub fn insert_dword(&self, key: &str, name: &str, value: u32) {
        self.insert_value(key, name, RegData::Dword(value), RegView::Default);
    }

    pub fn insert_dword_view(&self, key: &str, name: &str, value: u32, view: RegView) {
        self.insert_value(key, name, RegData::Dword(value), view);
    }

    pub fn insert_sz(&self, key: &str, name: &str, value: impl Into<String>) {
        self.insert_value(key, name, RegData::Sz(value.into()), RegView::Default);
    }

    pub fn insert_expand_sz(&self, key: &str, name: &str, value: impl Into<String>) {
        self.insert_value(key, name, RegData::ExpandSz(value.into()), RegView::Default);
    }

    pub fn insert_multi_sz(&self, key: &str, name: &str, values: Vec<String>) {
        self.insert_value(key, name, RegData::MultiSz(values), RegView::Default);
    }

    #[cfg(test)]
    pub fn load_reg_query(&self, output: &str, view: RegView) {
        for k in parse_reg_query(output) {
            self.create_key(&k.key, view);
            for v in k.values {
                let is_default =
                    v.name.is_empty() || v.name == "(Default)" || v.name == "(Standard)";
                if is_default && matches!(v.data.trim(), "(value not set)" | "(Wert nicht gesetzt)")
                {
                    continue;
                }
                let data = match v.kind.as_str() {
                    "REG_DWORD" => RegData::Dword(v.number().unwrap_or(0) as u32),
                    "REG_QWORD" => RegData::Qword(v.number().unwrap_or(0)),
                    "REG_SZ" => RegData::Sz(v.data.clone()),
                    "REG_EXPAND_SZ" => RegData::ExpandSz(v.data.clone()),
                    "REG_MULTI_SZ" => RegData::MultiSz(if v.data.is_empty() {
                        vec![]
                    } else {
                        v.data.split(r"\0").map(str::to_string).collect()
                    }),
                    "REG_BINARY" => {
                        let hex = v.data.trim();
                        let bytes = (0..hex.len())
                            .step_by(2)
                            .filter_map(|i| hex.get(i..i + 2))
                            .filter_map(|pair| u8::from_str_radix(pair, 16).ok())
                            .collect();
                        RegData::Binary(bytes)
                    }
                    _ => RegData::Sz(v.data.clone()),
                };
                if is_default {
                    self.insert_default(&k.key, data, view);
                } else {
                    self.insert_value(&k.key, &v.name, data, view);
                }
            }
        }
    }

    pub fn get_value_sync(&self, key: &str, name: &str, view: RegView) -> Option<RegData> {
        let st = self.state.lock().unwrap();
        let (lookup, _) = Self::canonical_key(key, view);
        st.keys
            .get(&lookup)
            .and_then(|k| k.values.get(&name.to_lowercase()))
            .map(|(_, d)| d.clone())
    }

    pub fn key_exists_sync(&self, key: &str, view: RegView) -> bool {
        let st = self.state.lock().unwrap();
        let (lookup, _) = Self::canonical_key(key, view);
        st.keys.contains_key(&lookup)
    }

    pub fn fail_reads_matching(&self, pattern: impl Into<String>, error: impl Into<String>) {
        self.state
            .lock()
            .unwrap()
            .read_errors
            .push((pattern.into().to_lowercase(), error.into()));
    }

    pub fn fail_writes_matching(&self, pattern: impl Into<String>, error: impl Into<String>) {
        self.state
            .lock()
            .unwrap()
            .write_errors
            .push((pattern.into().to_lowercase(), error.into()));
    }

    pub fn fail_deletes_matching(&self, pattern: impl Into<String>, error: impl Into<String>) {
        self.state
            .lock()
            .unwrap()
            .delete_errors
            .push((pattern.into().to_lowercase(), error.into()));
    }

    pub fn fail_exports_matching(&self, pattern: impl Into<String>, error: impl Into<String>) {
        self.state
            .lock()
            .unwrap()
            .export_errors
            .push((pattern.into().to_lowercase(), error.into()));
    }

    pub fn fail_verify_read_after_mutation(&self, error: impl Into<String>) {
        let mut st = self.state.lock().unwrap();
        st.verify_read_error = Some(error.into());
        st.mutated_since_verify_arm = false;
    }

    pub fn make_write_sticky(&self, key: &str, name: Option<&str>, view: RegView) {
        let (lookup, _) = Self::canonical_key(key, view);
        self.state
            .lock()
            .unwrap()
            .sticky_writes
            .push((lookup, name.map(str::to_lowercase)));
    }

    pub fn make_delete_sticky(&self, key: &str, name: Option<&str>, view: RegView) {
        let (lookup, _) = Self::canonical_key(key, view);
        self.state
            .lock()
            .unwrap()
            .sticky_deletes
            .push((lookup, name.map(str::to_lowercase)));
    }

    pub fn recorded_writes(&self) -> Vec<RecordedWrite> {
        self.state.lock().unwrap().writes.clone()
    }

    pub fn recorded_deletes(&self) -> Vec<RecordedDelete> {
        self.state.lock().unwrap().deletes.clone()
    }

    pub fn recorded_exports(&self) -> Vec<String> {
        self.state.lock().unwrap().exports.clone()
    }

    fn check_error(rules: &[(String, String)], lookup: &str) -> Result<(), String> {
        for (pattern, err) in rules {
            if pattern.is_empty() || lookup.contains(pattern.as_str()) {
                return Err(err.clone());
            }
        }
        Ok(())
    }

    fn render_export_bytes(st: &InMemoryState, lookup: &str) -> Result<Vec<u8>, String> {
        let prefix = format!(r"{lookup}\");
        let matched: Vec<&StoredKey> = st
            .keys
            .iter()
            .filter(|(k, _)| k.as_str() == lookup || k.starts_with(&prefix))
            .map(|(_, v)| v)
            .collect();
        if matched.is_empty() {
            return Err(format!("Registry key '{lookup}' does not exist"));
        }
        let mut text = String::from("Windows Registry Editor Version 5.00\r\n\r\n");
        for entry in matched {
            text.push_str(&format!("[{}]\r\n", entry.display_path));
            if let Some(ref def) = entry.default_value {
                text.push_str(&format_reg_data_line(None, def));
                text.push_str("\r\n");
            }
            for (display_name, data) in entry.values.values() {
                text.push_str(&format_reg_data_line(Some(display_name), data));
                text.push_str("\r\n");
            }
            text.push_str("\r\n");
        }
        Ok(utf16le_bom(&text))
    }
}

#[async_trait::async_trait]
impl RegistryStore for InMemoryRegistryStore {
    async fn query_key(
        &self,
        key: &str,
        view: RegView,
        recursive: bool,
    ) -> Result<Option<Vec<RegKeyValues>>, String> {
        let st = self.state.lock().unwrap();
        let lookup = st.prepare_read(key, view)?;
        let prefix = format!(r"{lookup}\");
        let mut results = Vec::new();
        for (k, entry) in &st.keys {
            if k.as_str() == lookup || (recursive && k.starts_with(&prefix)) {
                let mut values = Vec::new();
                if let Some(ref def) = entry.default_value {
                    values.push(def.to_reg_value(""));
                }
                for (display_name, data) in entry.values.values() {
                    values.push(data.to_reg_value(display_name));
                }
                results.push(RegKeyValues {
                    key: entry.display_path.clone(),
                    values,
                });
            }
        }
        Ok((!results.is_empty()).then_some(results))
    }

    async fn read_value(
        &self,
        key: &str,
        target: ValueTarget<'_>,
        view: RegView,
    ) -> Result<Option<RegValue>, String> {
        let st = self.state.lock().unwrap();
        let lookup = st.prepare_read(key, view)?;
        let Some(entry) = st.keys.get(&lookup) else {
            return Ok(None);
        };
        Ok(match target {
            ValueTarget::Default => entry.default_value.as_ref().map(|d| d.to_reg_value("")),
            ValueTarget::Named(name) => entry
                .values
                .get(&name.to_lowercase())
                .map(|(display_name, d)| d.to_reg_value(display_name)),
        })
    }

    async fn read_default_value_state(
        &self,
        key: &str,
        view: RegView,
    ) -> Result<Option<Option<RegValue>>, String> {
        let st = self.state.lock().unwrap();
        let lookup = st.prepare_read(key, view)?;
        Ok(st
            .keys
            .get(&lookup)
            .map(|entry| entry.default_value.as_ref().map(|d| d.to_reg_value(""))))
    }

    async fn read_string_values(&self, key: &str, view: RegView) -> Result<Vec<RegValue>, String> {
        let st = self.state.lock().unwrap();
        let lookup = st.prepare_read(key, view)?;
        let Some(entry) = st.keys.get(&lookup) else {
            return Ok(Vec::new());
        };
        Ok(entry
            .values
            .values()
            .filter_map(|(display_name, data)| match data {
                RegData::Sz(_) | RegData::ExpandSz(_) => Some(data.to_reg_value(display_name)),
                _ => None,
            })
            .collect())
    }

    async fn set_value(
        &self,
        key: &str,
        target: ValueTarget<'_>,
        data: &RegData,
        view: RegView,
    ) -> Result<(), String> {
        let mut st = self.state.lock().unwrap();
        let (lookup, _) = Self::canonical_key(key, view);
        Self::check_error(&st.write_errors, &lookup)?;
        st.writes.push(RecordedWrite {
            key: key.to_string(),
            value: target.owned_label(),
            data: data.clone(),
            view,
        });
        st.mutated_since_verify_arm = true;
        let target_lower = target.owned_label().map(|s| s.to_lowercase());
        if st
            .sticky_writes
            .iter()
            .any(|(k, n)| k == &lookup && n == &target_lower)
        {
            return Ok(());
        }
        let entry = Self::ensure_key(&mut st, key, view);
        match target {
            ValueTarget::Default => entry.default_value = Some(data.clone()),
            ValueTarget::Named(name) => {
                entry
                    .values
                    .insert(name.to_lowercase(), (name.to_string(), data.clone()));
            }
        }
        Ok(())
    }

    async fn delete_value(
        &self,
        key: &str,
        target: ValueTarget<'_>,
        view: RegView,
    ) -> Result<bool, String> {
        let mut st = self.state.lock().unwrap();
        let (lookup, _) = Self::canonical_key(key, view);
        Self::check_error(&st.delete_errors, &lookup)?;
        st.deletes.push(RecordedDelete {
            key: key.to_string(),
            value: target.owned_label(),
            view,
        });
        st.mutated_since_verify_arm = true;
        let target_lower = target.owned_label().map(|s| s.to_lowercase());
        if st
            .sticky_deletes
            .iter()
            .any(|(k, n)| k == &lookup && n == &target_lower)
        {
            return Ok(true);
        }
        let Some(entry) = st.keys.get_mut(&lookup) else {
            return Ok(false);
        };
        Ok(match target {
            ValueTarget::Default => entry.default_value.take().is_some(),
            ValueTarget::Named(name) => entry.values.remove(&name.to_lowercase()).is_some(),
        })
    }

    async fn delete_key(&self, key: &str, view: RegView) -> Result<bool, String> {
        let mut st = self.state.lock().unwrap();
        let (lookup, _) = Self::canonical_key(key, view);
        Self::check_error(&st.delete_errors, &lookup)?;
        st.deletes.push(RecordedDelete {
            key: key.to_string(),
            value: None,
            view,
        });
        st.mutated_since_verify_arm = true;
        if st
            .sticky_deletes
            .iter()
            .any(|(k, n)| k == &lookup && n.is_none())
        {
            return Ok(true);
        }
        let prefix = format!(r"{lookup}\");
        let to_remove: Vec<String> = st
            .keys
            .keys()
            .filter(|k| k.as_str() == lookup || k.starts_with(&prefix))
            .cloned()
            .collect();
        let removed = !to_remove.is_empty();
        for k in to_remove {
            st.keys.remove(&k);
        }
        Ok(removed)
    }

    async fn export_key_to_file(
        &self,
        key: &str,
        dest_file: &Path,
        view: RegView,
    ) -> Result<(), String> {
        let bytes = {
            let mut st = self.state.lock().unwrap();
            let (lookup, _) = Self::canonical_key(key, view);
            Self::check_error(&st.export_errors, &lookup)?;
            st.exports.push(key.to_string());
            Self::render_export_bytes(&st, &lookup)?
        };
        std::fs::write(dest_file, bytes).map_err(|e| format!("{}: {e}", dest_file.display()))
    }

    async fn find_clsid_inproc_servers(
        &self,
        _dll_name: &str,
    ) -> Result<Vec<(String, String)>, String> {
        let st = self.state.lock().unwrap();
        Self::check_error(&st.read_errors, r"software\classes\clsid")?;
        let mut pairs = Vec::new();
        for entry in st.keys.values() {
            let lower = entry.display_path.to_lowercase();
            let under_clsid = lower.starts_with(r"hkey_local_machine\software\classes\clsid\")
                || lower.starts_with(r"hkey_current_user\software\classes\clsid\");
            if !under_clsid || !lower.ends_with(r"\inprocserver32") {
                continue;
            }
            let mut parts = entry.display_path.rsplit('\\');
            parts.next();
            let Some(clsid) = parts.next().filter(|c| c.starts_with('{')) else {
                continue;
            };
            if let Some(RegData::Sz(path) | RegData::ExpandSz(path)) = &entry.default_value {
                pairs.push((clsid.to_string(), path.clone()));
            }
        }
        Ok(pairs)
    }
}
