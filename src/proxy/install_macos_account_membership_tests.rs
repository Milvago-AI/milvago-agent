use super::*;
use super::super::account_create::Presence;

#[test]
fn macos_account_membership_absent_user_never_queries_supplementary_groups() {
    for (presence, groups) in [(Presence::Empty, [None; 2]), (Presence::Group, [Some(true); 2])] {
        let calls = std::cell::Cell::new(0);
        assert!(creation_nss_check(presence, [None; 2], groups, 42001, || {
            calls.set(calls.get()+1); Ok(vec![42001, -1])
        }).is_ok());
        assert_eq!(calls.get(), 0, "Darwin's absent-user sentinel is not an account membership");
    }
}

#[test]
fn macos_account_membership_nss_aliases_are_refused_before_group_lookup() {
    for presence in [Presence::Empty, Presence::Group, Presence::Complete] {
        let users = if presence == Presence::Complete { [Some(true); 2] } else { [None; 2] };
        let groups = if presence == Presence::Empty { [None; 2] } else { [Some(true); 2] };
        for side in 0..2 { for index in 0..2 { for value in [None, Some(false), Some(true)] {
            let (mut u, mut g) = (users, groups); let item = if side == 0 { &mut u } else { &mut g };
            if item[index] == value { continue; } item[index] = value;
            assert!(creation_nss_check(presence, u, g, 42001, || panic!("foreign NSS identity reached group lookup")).is_err());
        } } }
    }
}

#[test]
fn macos_account_membership_created_user_keeps_strict_group_validation() {
    let calls = std::cell::Cell::new(0);
    assert!(creation_nss_check(Presence::Complete, [Some(true); 2], [Some(true); 2], 42001, || {
        calls.set(calls.get()+1); Ok(vec![42001])
    }).is_ok());
    assert_eq!(calls.get(), 1);
    for groups in [vec![], vec![-1], vec![42001,-1], vec![42001,0], vec![12,61], vec![42001,42001], vec![42001;65]] {
        assert!(creation_nss_check(Presence::Complete, [Some(true); 2], [Some(true); 2], 42001, || Ok(groups)).is_err());
    }
    assert!(creation_nss_check(Presence::Complete, [Some(true); 2], [Some(true); 2], 42001, || Err(Error::Unavailable)).is_err());
}

#[test]
fn macos_account_membership_directory_groups_are_not_process_credentials() {
    for groups in [vec![42001], vec![42001,12,61,701,100], vec![100,701,61,12,42001], vec![42001,42002]] {
        assert!(creation_nss_check(Presence::Complete, [Some(true); 2], [Some(true); 2], 42001, || Ok(groups)).is_ok());
    }
}

#[test]
fn macos_account_membership_invalid_primary_gid_never_reaches_lookup() {
    for presence in [Presence::Empty, Presence::Group, Presence::Complete] {
        let users = if presence == Presence::Complete { [Some(true); 2] } else { [None; 2] };
        let groups = if presence == Presence::Empty { [None; 2] } else { [Some(true); 2] };
        for gid in [0, i32::MAX as u32+1, u32::MAX] {
            assert!(creation_nss_check(presence, users, groups, gid, || panic!("invalid primary GID reached lookup")).is_err());
        }
    }
}

#[test]
fn macos_account_membership_unaligned_native_member_vector() {
    let mut bytes = [0u8; 2*std::mem::size_of::<*mut std::ffi::c_char>()];
    let base = bytes.as_mut_ptr();
    let offset = usize::from((base as usize)%std::mem::align_of::<*mut std::ffi::c_char>() == 0);
    let vector = unsafe { base.add(offset).cast::<*mut std::ffi::c_char>() };
    assert_ne!((vector as usize)%std::mem::align_of::<*mut std::ffi::c_char>(),0);
    unsafe { vector.write_unaligned(std::ptr::null_mut()); }
    assert!(unsafe { creation_nss_group_members_empty(vector) });
    let mut member = [b'x' as std::ffi::c_char,0];
    unsafe { vector.write_unaligned(member.as_mut_ptr()); }
    assert!(!unsafe { creation_nss_group_members_empty(vector) });
    assert!(unsafe { creation_nss_group_members_empty(std::ptr::null_mut()) });
}
