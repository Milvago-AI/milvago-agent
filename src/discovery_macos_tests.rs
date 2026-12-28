use super::*;
#[cfg_attr(target_os = "macos", allow(unused_imports))]
use std::{cell::Cell, fs, os::unix::fs::symlink, sync::atomic::{AtomicBool,Ordering}, time::Instant};

struct Echo;
impl Extractor for Echo {
    fn extract(&self,input:&[u8],budget:&Budget<'_>)->Result<Vec<u8>> {budget.check()?;Ok(input.to_vec())}
}
fn bundle(root:&Path,name:&str,value:&[u8])->std::path::PathBuf {
    let path=root.join(name).join("Contents");fs::create_dir_all(&path).unwrap();
    fs::write(path.join("Info.plist"),value).unwrap();path.parent().unwrap().to_owned()
}
fn packages(snapshot:&Snapshot)->Vec<String>{
    snapshot.facts.iter().flat_map(|f|f.fields.get(&Field::Package).into_iter().flatten().cloned()).collect()
}
fn snapshot()->Snapshot{collector::empty("fixture",1,1_700_000_000)}
fn coverage_status(snapshot:&Snapshot)->CoverageStatus {
    let coverage=snapshot.coverage.last().unwrap();assert_eq!(coverage.adapter,"installed-packages");assert!(!coverage.complete);coverage.status.clone()
}
#[test]
fn macos_app_inventory_projects_real_catalogue_installation_without_execution(){
    let root=tempfile::tempdir().unwrap();let app=bundle(root.path(),"Renamed.app",b"Ollama");
    // An executable bundle payload is deliberately irrelevant to the reader.
    fs::create_dir(app.join("MacOS")).unwrap();fs::write(app.join("MacOS/Ollama"),b"not a program").unwrap();
    let stop=AtomicBool::new(false);let budget=Budget::new(Duration::from_secs(2),&stop);
    let mut snapshot=snapshot();collect_with(&mut snapshot,&mut 0,&[root.path()],&budget,&Echo);
    assert_eq!(packages(&snapshot),["ollama"]);assert_eq!(coverage_status(&snapshot),CoverageStatus::Partial);
    assert_eq!(snapshot.facts[0].source,Source::Installation);
    let catalog=serde_json::from_slice(include_bytes!("../discovery-engine/catalog/factory.json")).unwrap();
    let result=milvago_discovery_engine::Engine::compile(&catalog).unwrap().evaluate(&snapshot).unwrap();
    assert!(result.identifications.iter().any(|i|i.application_id=="ollama"&&i.state==milvago_discovery_engine::State::Installed));
    assert!(result.communications.is_empty());
}
#[test]
fn macos_app_inventory_executable_field_rejects_binary_controls_and_paths(){
    for value in [b"".as_slice(),b"\x89PNG\r\n",b"../ollama",b"/bin/ollama",b"x\\y",b".",b"..",b"a\0b",b"a\nb",b"\xff"] {
        assert!(executable(value).is_err(),"{value:?}");
    }
    assert!(executable(&vec![b'x';NAME_LIMIT+1]).is_err());
    assert_eq!(executable(b"Ollama").unwrap(),"ollama");assert_eq!(executable("Éditeur".as_bytes()).unwrap(),"Éditeur");
}
#[test]
fn macos_app_inventory_never_follows_links_at_any_component(){
    let root=tempfile::tempdir().unwrap();let real=root.path().join("real");fs::create_dir(&real).unwrap();bundle(&real,"Good.app",b"ollama");
    let linked=root.path().join("linked");symlink(&real,&linked).unwrap();assert!(directory(&linked).is_err());assert!(directory(&linked.join("Good.app")).is_err());
    let stop=AtomicBool::new(false);let budget=Budget::new(Duration::from_secs(2),&stop);
    for boundary in ["app","folder","contents","plist"] {
        let selected=root.path().join(boundary);fs::create_dir(&selected).unwrap();
        match boundary {
            "app"=>symlink(real.join("Good.app"),selected.join("Alias.app")).unwrap(),
            "folder"=>symlink(&real,selected.join("folder")).unwrap(),
            "contents"=>{fs::create_dir(selected.join("Alias.app")).unwrap();symlink(real.join("Good.app/Contents"),selected.join("Alias.app/Contents")).unwrap();},
            _=>{fs::create_dir_all(selected.join("Alias.app/Contents")).unwrap();symlink(real.join("Good.app/Contents/Info.plist"),selected.join("Alias.app/Contents/Info.plist")).unwrap();},
        }
        let mut snapshot=snapshot();collect_with(&mut snapshot,&mut 0,&[&selected],&budget,&Echo);assert!(snapshot.facts.is_empty(),"{boundary}");
    }
}
#[test]
fn macos_app_inventory_refuses_special_linked_empty_and_oversized_metadata(){
    let root=tempfile::tempdir().unwrap();let stop=AtomicBool::new(false);let budget=Budget::new(Duration::from_secs(2),&stop);
    let app=bundle(root.path(),"Item.app",b"ollama");let file=app.join("Contents/Info.plist");let held=directory(root.path()).unwrap();let parts=[OsString::from("Item.app")];
    fs::hard_link(&file,root.path().join("hard")).unwrap();assert!(information(&held,&parts,&budget).is_err());fs::remove_file(root.path().join("hard")).unwrap();
    fs::write(&file,b"").unwrap();assert!(information(&held,&parts,&budget).is_err());
    fs::write(&file,vec![b'x';INPUT_LIMIT+1]).unwrap();assert!(information(&held,&parts,&budget).is_err());fs::remove_file(&file).unwrap();
    let name=CString::new(file.as_os_str().as_bytes()).unwrap();assert_eq!(unsafe{libc::mkfifo(name.as_ptr(),0o600)},0);assert!(information(&held,&parts,&budget).is_err());fs::remove_file(&file).unwrap();
    fs::create_dir(&file).unwrap();assert!(information(&held,&parts,&budget).is_err());
}
#[test]
fn macos_app_inventory_visits_bounded_nested_folders_but_not_bundle_payloads(){
    let root=tempfile::tempdir().unwrap();bundle(root.path(),"A/B/Nested.APP",b"ollama");bundle(root.path(),"Deep/A/B/C/Hidden.app",b"hidden");bundle(root.path(),"Outer.app/Contents/Inner.app",b"hidden");
    let stop=AtomicBool::new(false);let budget=Budget::new(Duration::from_secs(2),&stop);let mut snapshot=snapshot();
    collect_with(&mut snapshot,&mut 0,&[root.path()],&budget,&Echo);assert_eq!(packages(&snapshot),["ollama"]);
}
#[test]
fn macos_app_inventory_cursor_pages_all_candidates_and_skips_bad_records(){
    let root=tempfile::tempdir().unwrap();for i in 0..67{bundle(root.path(),&format!("{i:03}.app"),if i==0{b"bad/path".to_vec()}else{format!("package{i:03}").into_bytes()}.as_slice());}
    let stop=AtomicBool::new(false);let budget=Budget::new(Duration::from_secs(3),&stop);let mut cursor=usize::MAX;let mut all=std::collections::BTreeSet::new();
    for _ in 0..3{let mut snapshot=snapshot();collect_with(&mut snapshot,&mut cursor,&[root.path()],&budget,&Echo);assert!(snapshot.facts.len()<=PAGE);all.extend(packages(&snapshot));}
    assert_eq!(all.len(),66);assert!(all.contains("package066"));assert!(cursor<67);
}
#[test]
fn macos_app_inventory_deduplicates_names_and_enforces_projection_limits(){
    let root=tempfile::tempdir().unwrap();bundle(root.path(),"A.app",b"Ollama");bundle(root.path(),"B.app",b"ollama");let stop=AtomicBool::new(false);let budget=Budget::new(Duration::from_secs(3),&stop);
    let mut one=snapshot();collect_with(&mut one,&mut 0,&[root.path()],&budget,&Echo);assert_eq!(one.facts.len(),1);
    let mut entities=snapshot();for i in 0..milvago_discovery_engine::MAX_ENTITIES{entities.entities.push(Entity{id:format!("f/{i}"),display:None,kind:EntityKind::Host});}
    collect_with(&mut entities,&mut 0,&[root.path()],&budget,&Echo);assert_eq!(coverage_status(&entities),CoverageStatus::Saturated);assert_eq!(entities.entities.len(),milvago_discovery_engine::MAX_ENTITIES);assert!(entities.facts.is_empty());
    let mut facts=snapshot();facts.entities=one.entities.clone();facts.facts=vec![one.facts[0].clone();milvago_discovery_engine::MAX_FACTS];
    collect_with(&mut facts,&mut 0,&[root.path()],&budget,&Echo);assert_eq!(coverage_status(&facts),CoverageStatus::Saturated);assert_eq!(facts.facts.len(),milvago_discovery_engine::MAX_FACTS);
}
#[test]
fn macos_app_inventory_cancelled_or_expired_scan_never_reports_success(){
    let root=tempfile::tempdir().unwrap();bundle(root.path(),"A.app",b"ollama");let stop=AtomicBool::new(true);let budget=Budget::new(Duration::from_secs(2),&stop);let mut first=snapshot();
    collect_with(&mut first,&mut 0,&[root.path()],&budget,&Echo);assert_eq!(coverage_status(&first),CoverageStatus::Timeout);assert!(first.facts.is_empty());
    stop.store(false,Ordering::Release);let expired=Budget::new(Duration::ZERO,&stop);let mut second=snapshot();collect_with(&mut second,&mut 0,&[root.path()],&expired,&Echo);assert_eq!(coverage_status(&second),CoverageStatus::Timeout);
    struct Cancel<'a>(&'a AtomicBool);impl Extractor for Cancel<'_>{fn extract(&self,_:&[u8],_:&Budget<'_>)->Result<Vec<u8>>{self.0.store(true,Ordering::Release);Err("cancelled")}}
    let mut third=snapshot();collect_with(&mut third,&mut 0,&[root.path()],&budget,&Cancel(&stop));assert_eq!(coverage_status(&third),CoverageStatus::Timeout);assert!(third.facts.is_empty());
}
#[test]
fn macos_app_inventory_rechecks_last_extractor_deadline(){
    struct Late(Cell<usize>);impl Extractor for Late{fn extract(&self,_:&[u8],_:&Budget<'_>)->Result<Vec<u8>>{self.0.set(self.0.get()+1);std::thread::sleep(Duration::from_millis(220));Ok(b"ollama".to_vec())}}
    let root=tempfile::tempdir().unwrap();bundle(root.path(),"A.app",b"ollama");let stop=AtomicBool::new(false);let extractor=Late(Cell::new(0));let budget=Budget::new(Duration::from_millis(100),&stop);let mut snapshot=snapshot();
    collect_with(&mut snapshot,&mut 0,&[root.path()],&budget,&extractor);assert_eq!(extractor.0.get(),1);assert!(snapshot.facts.is_empty());assert_eq!(coverage_status(&snapshot),CoverageStatus::Timeout);
    let budget=Budget::new(Duration::from_secs(2),&stop);let mut only_item_expired=super::tests::snapshot();
    collect_with(&mut only_item_expired,&mut 0,&[root.path()],&budget,&extractor);assert!(only_item_expired.facts.is_empty());assert_eq!(coverage_status(&only_item_expired),CoverageStatus::Partial);
}
#[test]
fn macos_app_inventory_missing_parser_or_root_stays_unavailable(){
    struct Missing;impl Extractor for Missing{fn extract(&self,_:&[u8],_:&Budget<'_>)->Result<Vec<u8>>{Err("bundle_parser_unavailable")}}
    let root=tempfile::tempdir().unwrap();bundle(root.path(),"A.app",b"ollama");let stop=AtomicBool::new(false);let budget=Budget::new(Duration::from_secs(2),&stop);let mut first=snapshot();
    collect_with(&mut first,&mut 0,&[root.path()],&budget,&Missing);assert_eq!(coverage_status(&first),CoverageStatus::Unavailable);assert!(first.facts.is_empty());
    let mut second=snapshot();collect_with(&mut second,&mut 0,&[&root.path().join("missing")],&budget,&Echo);assert_eq!(coverage_status(&second),CoverageStatus::Unavailable);
}
#[test]
fn macos_app_inventory_index_saturation_is_explicit(){
    let root=tempfile::tempdir().unwrap();for i in 0..=NODE_LIMIT{fs::write(root.path().join(format!("{i:05}")),b"").unwrap();}
    let stop=AtomicBool::new(false);let budget=Budget::new(Duration::from_secs(5),&stop);let mut snapshot=snapshot();collect_with(&mut snapshot,&mut 0,&[root.path()],&budget,&Echo);assert_eq!(coverage_status(&snapshot),CoverageStatus::Saturated);assert!(snapshot.facts.is_empty());
}
fn parser(script:&str)->Command{
    let mut command=Command::new("/usr/bin/python3");command.args(["-I","-c",script]).env_clear().env("PATH","/usr/bin:/bin").env("HOME","/scratch/home").current_dir("/").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());command
}
#[test]
#[cfg(target_os="linux")]
fn macos_app_inventory_parser_transfers_complete_bounded_input(){
    let stop=AtomicBool::new(false);let budget=Budget::new(Duration::from_secs(2),&stop);let data=vec![b'x';INPUT_LIMIT];
    let output=capture(parser("import sys; x=sys.stdin.buffer.read(); assert len(x)==65536 and x==b'x'*65536; sys.stdout.buffer.write(b'Ollama')"),&data,&budget).unwrap();assert_eq!(output,b"Ollama");
}
#[test]
#[cfg(target_os="linux")]
fn macos_app_inventory_parser_refuses_bad_exit_excess_output_and_timeout(){
    let stop=AtomicBool::new(false);
    for script in ["import sys; sys.stdin.buffer.read(); sys.exit(7)","import sys; sys.stdin.buffer.read(); sys.stdout.buffer.write(b'x'*161)","import time; time.sleep(30)"] {
        let budget=Budget::new(Duration::from_millis(300),&stop);let start=Instant::now();assert!(capture(parser(script),b"x",&budget).is_err());assert!(start.elapsed()<Duration::from_secs(2));
    }
    let budget=Budget::new(Duration::from_secs(1),&stop);assert!(capture(parser("raise AssertionError()"),b"",&budget).is_err());
}
#[test]
fn macos_app_inventory_cursor_cache_is_backwards_compatible_and_non_authorizing(){
    let mut cache:crate::discovery::Cache=serde_json::from_str("{}").unwrap();assert_eq!(cache.macos_install_cursor,0);cache.macos_install_cursor=usize::MAX;
    let bytes=serde_json::to_vec(&cache).unwrap();let decoded:crate::discovery::Cache=serde_json::from_slice(&bytes).unwrap();assert_eq!(decoded.macos_install_cursor,usize::MAX);
}

#[test]
#[cfg(target_os="linux")]
fn macos_app_inventory_parser_timeout_reaps_only_its_owned_child(){
    let root=tempfile::tempdir().unwrap();let record=root.path().join("owned-pid");
    let mut command=parser("import os,sys,time; open(sys.argv[1],'w').write(str(os.getpid())); time.sleep(30)");command.arg(&record);
    let stop=AtomicBool::new(false);let budget=Budget::new(Duration::from_millis(750),&stop);
    assert_eq!(capture(command,b"x",&budget).unwrap_err(),"timeout");
    let pid=fs::read_to_string(record).unwrap().parse::<i32>().unwrap();assert!(pid>0);
    let mut status=0;assert_eq!(unsafe{libc::waitpid(pid,&mut status,libc::WNOHANG)},-1);
    assert_eq!(std::io::Error::last_os_error().raw_os_error(),Some(libc::ECHILD));
}

#[test]
fn macos_app_inventory_persisted_acquisition_cursor_reaches_next_page(){
    let root=tempfile::tempdir().unwrap();let apps=root.path().join("apps");fs::create_dir(&apps).unwrap();
    for i in 0..67{bundle(&apps,&format!("{i:03}.app"),format!("package{i:03}").as_bytes());}
    let stop=AtomicBool::new(false);let budget=Budget::new(Duration::from_secs(3),&stop);
    let mut acquired=crate::discovery::Cache::default();let mut first=snapshot();
    collect_with(&mut first,&mut acquired.macos_install_cursor,&[&apps],&budget,&Echo);assert_eq!(acquired.macos_install_cursor,PAGE);
    acquired.http_cursor=13;acquired.vm_http_cursor=17;acquired.settings_revision=999;
    {
        let store=crate::Store::open(root.path()).unwrap();let mut checked=crate::State::default();
        checked.discovery.settings_revision=7;checked.discovery.catalog_revision=8;checked.discovery.completed_runs=vec!["fixture-run".into()];
        // This is the same merge used by pass after its identity/revision guards.
        checked.discovery.retain_acquired_cursors(&acquired);store.save(&checked).unwrap();
    }
    let mut reloaded=crate::Store::open(root.path()).unwrap().load().unwrap();
    assert_eq!(reloaded.discovery.settings_revision,7);assert_eq!(reloaded.discovery.catalog_revision,8);assert_eq!(reloaded.discovery.completed_runs,["fixture-run"]);
    assert_eq!(reloaded.discovery.http_cursor,13);assert_eq!(reloaded.discovery.vm_http_cursor,17);assert_eq!(reloaded.discovery.macos_install_cursor,PAGE);
    let mut second=snapshot();collect_with(&mut second,&mut reloaded.discovery.macos_install_cursor,&[&apps],&budget,&Echo);
    let first:std::collections::BTreeSet<_>=packages(&first).into_iter().collect();let second:std::collections::BTreeSet<_>=packages(&second).into_iter().collect();
    assert_eq!(first.len(),PAGE);assert_eq!(second.len(),PAGE);assert!(first.is_disjoint(&second));assert!(second.contains("package063"));
}
