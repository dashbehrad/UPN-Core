fn main() {
    println!("cargo:rerun-if-changed=../../assets/upn-logo.ico");
    #[cfg(windows)]
    {
        let icon_path = std::path::Path::new("../../assets/upn-logo.ico");
        let mut res = winres::WindowsResource::new();
        if icon_path.exists() {
            res.set_icon("../../assets/upn-logo.ico");
        }
        // UPN is a VPN client: TUN mode creates the Wintun adapter and edits
        // firewall rules, which need administrator rights. Requesting elevation
        // in the manifest makes Windows show the UAC prompt as soon as the app
        // is launched (Start menu, desktop shortcut or a upn:// link) instead
        // of failing partway through connecting.
        res.set_manifest(
            r#"<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="requireAdministrator" uiAccess="false" />
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}" />
    </application>
  </compatibility>
</assembly>
"#,
        );
        if let Err(err) = res.compile() {
            println!("cargo:warning=Failed to embed Windows resources: {}", err);
        }
    }
}
