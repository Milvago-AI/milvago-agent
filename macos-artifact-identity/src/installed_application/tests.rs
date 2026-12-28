use super::*;
unsafe extern "C"{
    fn mlv_application_delivery_kind(location:i32)->i32;
    fn mlv_application_delivery_root_name(edition:u32,location:i32)->*const std::ffi::c_char;
}
#[test]fn application_delivery_replacement_location_is_fixed_and_not_a_source_reader(){
    for edition in [Edition::Community,Edition::Commercial]{
        let expected=make(edition,Architecture::Arm64,[4096,8192,16384],[[7;20],[8;20]],[[9;20],[10;20],[11;20]]).unwrap();let numeric=u32::from(edition==Edition::Commercial);
        let name=unsafe{mlv_application_delivery_root_name(numeric,5)};assert!(!name.is_null());let name=unsafe{std::ffi::CStr::from_ptr(name)}.to_str().unwrap();
        assert_eq!(expected.replacement_staging_path(),Path::new("/Applications").join(name));assert!(name.ends_with(".next"));assert!(!name.contains('/'));assert_ne!(expected.replacement_staging_path(),expected.path());assert_ne!(expected.replacement_staging_path(),expected.source_path());assert_ne!(expected.replacement_staging_path(),expected.staging_path());
        let kind=unsafe{mlv_application_delivery_kind(5)};assert_eq!(kind&1,0);assert_eq!(kind&4,0);assert_eq!(kind&2,2);
    }
}
#[test]fn application_delivery_location_roles_preserve_existing_layout_boundaries(){
    for(location,source,release,staged)in [(0,false,false,false),(1,true,false,false),(2,false,false,true),(3,true,true,false),(4,true,true,false),(5,false,false,true)]{
        let kind=unsafe{mlv_application_delivery_kind(location)};assert!(kind>=0);assert_eq!(kind&1!=0,source);assert_eq!(kind&4!=0,release);assert_eq!(kind&2!=0,staged);assert!(!(source&&staged));
        for edition in [0,1]{let name=unsafe{mlv_application_delivery_root_name(edition,location)};assert!(!name.is_null());let name=unsafe{std::ffi::CStr::from_ptr(name)}.to_str().unwrap();
            if location==2{assert!(name.ends_with(".pending"));}else if location==5{assert!(name.ends_with(".next"));}else{assert!(name.ends_with(".app"));}
        }
    }
}
#[test]fn application_delivery_unknown_location_or_edition_never_selects_a_directory(){
    for location in [-1,i32::MIN,i32::MAX,6,7,0x10000005,i32::from_be_bytes(*b"\x89PNG")]{
        assert_eq!(unsafe{mlv_application_delivery_kind(location)},-1);for edition in [0,1,2,u32::MAX]{assert!(unsafe{mlv_application_delivery_root_name(edition,location)}.is_null());}
    }
    for edition in [2,3,u32::MAX]{for location in 0..6{assert!(unsafe{mlv_application_delivery_root_name(edition,location)}.is_null());}}
}
#[test]fn application_delivery_replacement_has_no_portable_native_success(){
    let expected=expected();
    #[cfg(not(target_os="macos"))]assert!(matches!(inspect_replacement_application(&expected),Err(Error::Unavailable)));
    assert_eq!(expected.replacement_staging_path(),Path::new("/Applications/.milvago-community-application.next"));
}
fn part(bytes:u64,n:u8)->CapturedReviewPart{CapturedReviewPart::new(bytes,&hex(&[n;32])).unwrap()}
fn expected()->ExpectedInstalledApplication{make(Edition::Community,Architecture::Arm64,[4096,8192,16384],[[7;20],[8;20]],[[9;20],[10;20],[11;20]]).unwrap()}
fn make(edition:Edition,architecture:Architecture,sizes:[u64;3],agents:[[u8;20];2],pins:[[u8;20];3])->Result<ExpectedInstalledApplication,Error>{ExpectedInstalledApplication::new(edition,"AAAAAAAAAA","9.99.1",&"11".repeat(32),architecture,std::array::from_fn(|i|part(sizes[i],i as u8+1)),agents,pins,[7;20])}
fn facts(e:&ExpectedInstalledApplication)->[NativeObservation;3]{std::array::from_fn(|i|{let r=&e.native.roles[i];let mut f=NativeObservation{bytes:r.bytes,sha256:r.sha256,count:1,..Default::default()};f.slices[0]=NativeSlice{cpu:r.cpus[0],algorithm:2,flags:0x12000,cdhash:e.native.cdhashes[i]};f})}
fn parts(e:&ExpectedInstalledApplication)->[ApplicationSourcePart;APPLICATION_FILES]{std::array::from_fn(|i|if let Some(role)=APPLICATION_EXECUTABLES.iter().position(|n|*n==i){ApplicationSourcePart{bytes:e.native.roles[role].bytes,sha256:e.native.roles[role].sha256}}else{ApplicationSourcePart{bytes:16,sha256:[i as u8+1;32]}})}
#[test]fn application_delivery_layout_nodes_join_every_file_id_without_a_caller_recipe(){
    for edition in [Edition::Community,Edition::Commercial]{let e=make(edition,Architecture::Arm64,[4096;3],[[7;20],[8;20]],[[9;20],[10;20],[11;20]]).unwrap();let nodes=e.nodes().unwrap();assert_eq!(nodes.len(),APPLICATION_NODES);assert_eq!(nodes.iter().filter(|n|n.file().is_some()).count(),APPLICATION_FILES);
        let mut paths:Vec<std::path::PathBuf>=Vec::new();let mut files=Vec::new();for(i,n)in nodes.iter().enumerate(){assert!(n.parent().is_some_and(|p|p<i)||i==0&&n.parent().is_none());let path=n.parent().map_or_else(||std::path::PathBuf::from(n.name()),|p|paths[p].join(n.name()));if let Some(f)=n.file(){assert_eq!(path,f.relative_path(edition).unwrap());assert_eq!(n.installed_mode(),f.installed_mode());files.push(f.index());}else{assert_eq!(n.installed_mode(),0o755);}paths.push(path);}
        assert_eq!(files,(0..APPLICATION_FILES).collect::<Vec<_>>());assert_eq!([12,30,APPLICATION_NODES-9].map(|n|nodes[n].file().unwrap().index()),APPLICATION_EXECUTABLES);assert_ne!(e.staging_path(),e.path());assert!(e.staging_path().file_name().unwrap().to_str().unwrap().starts_with(".milvago-"));
    }
}
#[cfg(not(target_os="macos"))]
#[test]fn application_delivery_staging_and_applications_parent_have_no_portable_native_success(){
    let e=expected();assert_eq!(inspect_staged_application(&e).err(),Some(Error::Unavailable));assert_eq!(inspect_applications_parent().err(),Some(Error::Unavailable));
    let parent=ApplicationsParentObservation{};assert_eq!(parent.check(),Err(Error::Unavailable));assert_eq!(parent.directory().err(),Some(Error::Unavailable));assert_eq!(parent.close(),Err(Error::Unavailable));
    let mut stage=StagedApplicationObservation{inner:Delivery{expected:e.clone()}};assert!(stage.matches(&e));assert_eq!(stage.check(),Err(Error::Unavailable));assert_eq!(stage.revalidate(),Err(Error::Unavailable));assert_eq!(stage.close(),Err(Error::Unavailable));
}
#[test]fn application_delivery_expected_has_fixed_paths_roles_thin_cpu_and_native_abi(){
    unsafe extern "C"{fn mlv_installed_application_expected_size()->usize;}
    assert_eq!(unsafe{mlv_installed_application_expected_size()},std::mem::size_of::<NativeInstalledApplication>());
    for edition in [Edition::Community,Edition::Commercial]{for architecture in [Architecture::Arm64,Architecture::Intel64]{
        let e=make(edition,architecture,[4096,8192,16384],[[7;20],[8;20]],[[9;20],[10;20],[11;20]]).unwrap();
        assert_eq!(e.executable_sizes(),[4096,8192,16384]);assert_eq!(e.native.roles.each_ref().map(|r|r.profile),[6,5,4]);
        assert!(e.native.roles.iter().all(|r|r.count==1&&r.cpus==[architecture.cpu(),0]));admit_application(&e,facts(&e)).unwrap();
        let name=if edition==Edition::Community{"Milvago Community.app"}else{"Milvago Enterprise.app"};let sub=if edition==Edition::Community{"community"}else{"commercial"};
        assert_eq!(e.path(),Path::new("/Applications").join(name));assert_eq!(e.source_path(),Path::new("/Library/Application Support/Milvago").join(sub).join("installation/application-source").join(name));
    }}
}
#[test]fn application_delivery_expected_refuses_zero_unsorted_or_colliding_pins(){
    for agents in [[[0;20],[8;20]],[[7;20],[0;20]],[[7;20],[7;20]],[[8;20],[7;20]]]{assert!(make(Edition::Community,Architecture::Arm64,[4096;3],agents,[[9;20],[10;20],[11;20]]).is_err());}
    for i in 0..3{for pin in [[0;20],[7;20],[8;20]]{let mut pins=[[9;20],[10;20],[11;20]];pins[i]=pin;assert!(make(Edition::Community,Architecture::Arm64,[4096;3],[[7;20],[8;20]],pins).is_err());}}
    for i in 0..3{for j in 0..3{if i!=j{let mut pins=[[9;20],[10;20],[11;20]];pins[i]=pins[j];assert!(make(Edition::Community,Architecture::Arm64,[4096;3],[[7;20],[8;20]],pins).is_err());}}}
}
#[test]fn application_delivery_native_expected_refuses_foreign_context_and_noncanonical_c_fields(){
    for role in 0..3{for kind in 0..15{let mut e=expected().native;let r=&mut e.roles[role];match kind{
        0=>r.edition=2,1=>r.profile=1,2=>r.count=2,3=>r.cpus[0]=0,4=>r.cpus[1]=ARM,5=>r.team[0]=b'b',6=>r.team[10]=b'A',7=>r.release[0]=b'0',8=>r.release[23]=b'1',9=>r.source[0]=b'g',10=>r.source[64]=b'1',11=>r.binary[64]=b'x',12=>r.bytes=32,13=>r.bytes=67108865,_=>r.sha256=[0;32]};assert_eq!(unsafe{mlv_installed_application_expected_valid(&e)},0,"role {role} kind {kind}");}}
    let mut e=expected().native;for r in &mut e.roles{r.bytes=67108864;}assert_eq!(unsafe{mlv_installed_application_expected_valid(&e)},0);
}
#[test]fn application_delivery_native_admission_requires_every_expected_executable_pin_and_flags(){
    let e=expected();admit_application(&e,facts(&e)).unwrap();
    for i in 0..3{for kind in 0..6{let mut f=facts(&e);match kind{0=>f[i].bytes+=1,1=>f[i].sha256[0]^=1,2=>f[i].count=2,3=>f[i].slices[0].cpu=INTEL,4=>f[i].slices[0].cdhash[0]^=1,_=>f[i].count=0};assert!(admit_application(&e,f).is_err());}
        for flags in [0,2,0x2000,0x10000,0x12002]{let mut f=facts(&e);f[i].slices[0].flags=flags;assert_eq!(admit_application(&e,f),Err(Error::Signature));}
        for algorithm in [0,1,3,5]{let mut f=facts(&e);f[i].slices[0].algorithm=algorithm;assert_eq!(admit_application(&e,f),Err(Error::Signature));}
        let mut f=facts(&e);f[i].slices[0].algorithm=4;admit_application(&e,f).unwrap();
    }
}
#[test]fn application_delivery_closed_file_ids_paths_and_executable_permissions_match_all_three_roles(){
    assert!(ApplicationFile::from_index(APPLICATION_FILES as u32).is_err()&&ApplicationFile::from_index(u32::MAX).is_err());
    for edition in [Edition::Community,Edition::Commercial]{let paths=ApplicationFile::ALL.map(|f|f.relative_path(edition).unwrap());assert_eq!(paths.iter().collect::<std::collections::BTreeSet<_>>().len(),APPLICATION_FILES);
        for(i,name)in [(1,"Contents/MacOS/milvago-safari-app"),(13,"Contents/PlugIns/Milvago Safari.appex/Contents/MacOS/milvago-safari-extension")]{assert_eq!(paths[i],Path::new(name));}
        let sub=if edition==Edition::Community{"community"}else{"commercial"};assert_eq!(paths[APPLICATION_EXECUTABLES[2]],Path::new(&format!("Contents/Library/SystemExtensions/ai.milvago.{sub}.network-proxy.systemextension/Contents/MacOS/milvago-network-proxy")));
        assert_eq!(ApplicationFile::ALL.iter().filter(|f|f.installed_mode()==0o755).map(|f|f.index()).collect::<Vec<_>>(),APPLICATION_EXECUTABLES);
        for(file,path)in ApplicationFile::ALL.into_iter().zip(paths){assert!(path.is_relative()&&!path.components().any(|c|matches!(c,std::path::Component::ParentDir)));assert!(file_node(file).unwrap().1>0);}
    }
}
#[test]fn application_delivery_ticket_has_a_distinct_bounded_readonly_file_id(){
    let ticket=ApplicationFile::from_index(APPLICATION_FILES as u32-1).unwrap();
    for edition in [Edition::Community,Edition::Commercial]{
        assert_eq!(ticket.relative_path(edition).unwrap(),Path::new("Contents/CodeResources"));
        assert_ne!(ticket.relative_path(edition).unwrap(),ApplicationFile::from_index(3).unwrap().relative_path(edition).unwrap());
    }
    assert_eq!(ticket.maximum_bytes().unwrap(),2*1024*1024);assert_eq!(ticket.installed_mode(),0o644);
}
#[test]fn application_delivery_source_measurements_enforce_each_file_limit_and_all_executable_identities(){
    let e=expected();admit_parts(&e,&parts(&e)).unwrap();
    for file in ApplicationFile::ALL{let i=file.index();for size in [0,file_node(file).unwrap().1+1,u64::MAX]{let mut p=parts(&e);p[i].bytes=size;assert_eq!(admit_parts(&e,&p),Err(Error::Snapshot));}
        let mut p=parts(&e);p[i].sha256=[0;32];assert_eq!(admit_parts(&e,&p),Err(Error::Snapshot));}
    for i in APPLICATION_EXECUTABLES{let mut p=parts(&e);p[i].bytes+=1;assert_eq!(admit_parts(&e,&p),Err(Error::Snapshot));let mut p=parts(&e);p[i].sha256[0]^=1;assert_eq!(admit_parts(&e,&p),Err(Error::Snapshot));}
    let mut p=parts(&e);for v in &mut p[APPLICATION_RESOURCES]{v.bytes=2*1024*1024;}assert_eq!(admit_parts(&e,&p),Err(Error::Snapshot));
    let e=make(Edition::Community,Architecture::Arm64,[64*1024*1024,64*1024*1024-33,33],[[7;20],[8;20]],[[9;20],[10;20],[11;20]]).unwrap();assert_eq!(admit_parts(&e,&parts(&e)),Err(Error::Snapshot));
}
#[cfg(not(target_os="macos"))]
#[test]fn application_delivery_handles_have_no_portable_native_success_or_unbounded_read(){
    let e=expected();assert_eq!(inspect_installed_application(&e).err(),Some(Error::Unavailable));assert_eq!(inspect_application_source(&e).err(),Some(Error::Unavailable));
    let mut s=ApplicationSourceObservation{parts:parts(&e),inner:Delivery{expected:e.clone()}};
    assert!(s.matches(&e));let file=ApplicationFile::ALL[0];assert_eq!(s.read(file,0,&mut[]),Err(Error::Expected));assert_eq!(s.read(file,0,&mut vec![0;65537]),Err(Error::Expected));assert_eq!(s.read(file,u64::MAX,&mut[0]),Err(Error::Expected));assert_eq!(s.read(file,0,&mut[0]),Err(Error::Unavailable));assert_eq!(s.check(),Err(Error::Unavailable));assert_eq!(s.revalidate(),Err(Error::Unavailable));assert_eq!(s.close(),Err(Error::Unavailable));
}

#[test]fn application_delivery_selected_agent_is_independent_member_not_sorted_cpu_position(){
    for architecture in [Architecture::Arm64,Architecture::Intel64]{for selected in [7,8]{let e=ExpectedInstalledApplication::new(Edition::Community,"AAAAAAAAAA","9.99.1",&"11".repeat(32),architecture,std::array::from_fn(|i|part(4096,i as u8+1)),[[7;20],[8;20]],[[9;20],[10;20],[11;20]],[selected;20]).unwrap();assert_eq!(e.native.selected_agent,[selected;20]);assert_eq!(unsafe{mlv_installed_application_expected_valid(&e.native)},1);}}
    for selected in [[0;20],[9;20],[55;20]]{let mut native=expected().native;native.selected_agent=selected;assert_eq!(unsafe{mlv_installed_application_expected_valid(&native)},0);}
}
