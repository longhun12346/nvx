use super::*;

struct Assets {
    directory: PathBuf,
    config: VmConfig,
}

impl Assets {
    fn new() -> Self {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let directory =
            std::env::temp_dir().join(format!("nvxd-assets-{:x}", u128::from_le_bytes(nonce)));
        std::fs::create_dir(&directory).unwrap();
        for name in ["openvmm", "kernel", "base", "agent", "distro"] {
            let mut bytes = vec![0; 2048];
            bytes[..name.len()].copy_from_slice(name.as_bytes());
            std::fs::write(directory.join(name), bytes).unwrap();
        }
        let config = VmConfig {
            live_processes: Arc::new(AtomicUsize::new(0)),
            openvmm: directory.join("openvmm"),
            kernel: directory.join("kernel"),
            initrd: directory.join("base"),
            guest_agent: directory.join("agent"),
            distro: directory.join("distro"),
            hypervisor: Hypervisor::Whp,
            store: directory.join("state/store"),
            snapshot: None,
            memory_mib: 1024,
            processors: 1,
            session_capacity: 64,
            cpu_profile: "host".to_owned(),
            guest_build: "0.1.0".to_owned(),
            anchor: directory.join("anchor"),
            generation: 1,
            control_pipe: String::new(),
            network: None,
        };
        Self { directory, config }
    }
}

impl Drop for Assets {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.directory).unwrap();
    }
}

fn replace_preserving_metadata(path: &std::path::Path) {
    let metadata = std::fs::metadata(path).unwrap();
    let mut bytes = std::fs::read(path).unwrap();
    bytes[0] ^= 0xff;
    std::fs::write(path, bytes).unwrap();
    let file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
    file.set_times(std::fs::FileTimes::new().set_modified(metadata.modified().unwrap()))
        .unwrap();
    assert_eq!(file.metadata().unwrap().len(), metadata.len());
    assert_eq!(
        file.metadata().unwrap().modified().unwrap(),
        metadata.modified().unwrap()
    );
}

#[test]
fn same_size_and_timestamp_do_not_hide_changed_asset_contents() {
    let assets = Assets::new();
    let paths = [
        &assets.config.openvmm,
        &assets.config.kernel,
        &assets.config.initrd,
        &assets.config.guest_agent,
        &assets.config.distro,
    ];
    for path in paths {
        let before = warm_key(&assets.config).unwrap();
        let identity = artifact_identity(path).unwrap();
        replace_preserving_metadata(path);
        assert_ne!(artifact_identity(path).unwrap(), identity);
        assert_ne!(warm_key(&assets.config).unwrap(), before);
    }
}

#[test]
fn changed_agent_gets_another_archive_without_overwriting_the_old_runtime() {
    let assets = Assets::new();
    let first = warm_assets(&assets.config).unwrap();
    let contents = std::fs::read(&first.initramfs).unwrap();
    assert!(Arc::ptr_eq(&first, &warm_assets(&assets.config).unwrap()));
    replace_preserving_metadata(&assets.config.guest_agent);
    let second = warm_assets(&assets.config).unwrap();
    assert_ne!(first.initramfs, second.initramfs);
    assert_ne!(first.runtime.identity, second.runtime.identity);
    assert_eq!(std::fs::read(&first.initramfs).unwrap(), contents);
    assert_ne!(std::fs::read(&second.initramfs).unwrap(), contents);
}

#[test]
fn warm_cache_includes_build_and_output_directory() {
    let assets = Assets::new();
    let first = warm_key(&assets.config).unwrap();
    let mut other = assets.config.clone();
    other.guest_build = "another-build".to_owned();
    let build = warm_key(&other).unwrap();
    assert_ne!(first, build);
    assert_ne!(first.initramfs_path(), build.initramfs_path());
    other = assets.config.clone();
    other.store = assets.directory.join("other/store");
    let directory = warm_key(&other).unwrap();
    assert_ne!(first, directory);
    assert_ne!(first.initramfs_path(), directory.initramfs_path());
}

#[test]
fn missing_assets_are_not_cached_as_an_empty_file() {
    let assets = Assets::new();
    std::fs::remove_file(&assets.config.guest_agent).unwrap();
    let error = warm_key(&assets.config).unwrap_err();
    assert_eq!(error.0, "E_BACKEND_START_ASSET");
    assert!(error.1.contains("agent"));
}

#[test]
fn background_prewarm_targets_the_launches_output_directory() {
    let assets = Assets::new();
    prewarm(&assets.config).unwrap().join().unwrap();
    let mut launch = assets.config.clone();
    launch.store = launch.store.join("vm-1");
    let expected = warm_key(&launch).unwrap().initramfs_path();
    assert!(
        expected.is_file(),
        "prewarm must compose in the actual launch directory"
    );
    assert_eq!(warm_assets(&launch).unwrap().initramfs, expected);
}
