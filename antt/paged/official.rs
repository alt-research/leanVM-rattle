#[cfg(test)]
mod paged_memory {
    use super::*;

    const LAST: u32 = 65_535;
    const NEXT: u32 = 65_536;

    fn program() -> Program {
        // The serial run stops before executing the fourth instruction.
        let set = |o, k| Op::Set {
            o,
            k: verifier::E::new(k, 0, 0),
        };
        Program::from(isa::CompiledProgram {
            prog: vec![set(LAST, 11), set(NEXT, 22), set(LAST, 11), set(0, 0)],
            hints: Default::default(),
            main_frame: NEXT + 1,
            fn_ranges: vec![("main".to_string(), 0, 4)],
            src_lines: vec![(10, 0), (11, 0), (12, 0), (13, 0)],
            src_files: Vec::new(),
        })
    }

    fn memory(program: &Program) -> Mem<'_> {
        Mem {
            pages: Vec::new(),
            used: 0,
            counts: 0,
            links: FastMap::default(),
            unwritten_reads: Vec::new(),
            program,
            dbg_pc: 0,
            dbg_hint: None,
            g: GPow::new(6),
        }
    }

    fn written(word: F192, count: u32) -> Cell {
        Cell {
            word,
            count,
            state: State::Written,
        }
    }

    #[test]
    fn reservation_and_skipped_pages_preserve_the_used_prefix() {
        let p = program();
        let mut m = memory(&p);
        assert_eq!(m.put_counted(0, F192::ONE), Ok(0));
        m.reserve(PAGE);
        assert_eq!((m.used, m.pages.len()), (1, 2));
        assert!(m.covered(1).is_none());
        assert!(m.covered(NEXT).is_none());
        assert!(m.pages[1].iter().all(|&c| c == Cell::UNWRITTEN));
        m.ensure(3 * PAGE + 1);
        assert_eq!((m.used, m.pages.len()), (3 * PAGE + 2, 4));
        assert_eq!(m.cell(0), written(F192::ONE, 1));
        assert!(
            m.pages
                .iter()
                .flat_map(|p| p.iter())
                .skip(1)
                .all(|&c| c == Cell::UNWRITTEN)
        );
        assert_eq!(m.covered(3 * NEXT + 1), Some(&Cell::UNWRITTEN));
        assert!(m.covered(3 * NEXT + 2).is_none());
        m.reserve(0);
        m.ensure(1);
        assert_eq!((m.used, m.pages.len(), m.counts), (3 * PAGE + 2, 4, 1));
    }

    #[test]
    fn growth_exposes_the_existing_reserved_suffix() {
        let p = program();
        let mut m = memory(&p);
        m.reserve(PAGE + 2);
        // Model a nonblank suffix to show why zero extension needs a premise.
        let marker = written(F192::ONE, 0);
        m.pages[1][1] = marker;
        assert_eq!(m.cell(NEXT + 1), Cell::UNWRITTEN);
        assert_eq!(m.get(NEXT + 1), F192::ZERO);
        assert!(!m.written(NEXT + 1));
        assert_eq!(m.used, 0);
        m.ensure(PAGE + 2);
        assert_eq!(m.cell(NEXT + 1), marker);
        assert_eq!(m.cell(NEXT + 2), Cell::UNWRITTEN);
        assert_eq!((m.used, m.pages.len()), (PAGE + 3, 2));
    }

    #[test]
    fn distinct_addresses_reach_distinct_slots_across_two_full_pages() {
        assert_eq!((PAGE_LOG, PAGE), (16, 65_536));
        let p = program();
        let mut m = memory(&p);
        for i in 0..=2 * NEXT {
            let value = F192::new(u64::from(i) + 1, 0, 0);
            assert_eq!(m.store(i, value), Ok(false));
            assert_eq!(m.used, i as usize + 1);
        }
        // Check every physical slot after all writes using division and remainder.
        for i in 0..=2 * NEXT {
            let expected = written(F192::new(u64::from(i) + 1, 0, 0), 0);
            assert_eq!(m.pages[(i / NEXT) as usize][(i % NEXT) as usize], expected);
            assert_eq!(m.cell(i), expected);
        }
    }

    #[test]
    fn linked_zero_store_returns_the_old_flag_and_preserves_counts() {
        let p = program();
        let mut m = memory(&p);
        m.link(LAST, NEXT);
        assert_eq!(m.bump(LAST), 0);
        let links = m.links.clone();
        let neighbor = m.cell(NEXT);
        assert_eq!(neighbor.state, State::Linked);
        assert_eq!(m.store(LAST, F192::ZERO), Ok(true));
        assert_eq!(m.store(LAST, F192::ZERO), Ok(false));
        assert_eq!(m.cell(LAST), written(F192::ZERO, 1));
        assert_eq!(m.cell(NEXT), neighbor);
        assert_eq!(m.links, links);
        assert_eq!(m.counts, 1);
    }

    #[test]
    fn fresh_zero_and_fresh_read_have_different_counts() {
        let p = program();
        let mut m = memory(&p);
        assert_eq!(m.store(LAST, F192::ZERO), Ok(false));
        assert_eq!(m.store(LAST, F192::ZERO), Ok(false));
        assert_eq!(m.cell(LAST), written(F192::ZERO, 0));
        assert_eq!(m.get(NEXT), F192::ZERO);
        assert_eq!(m.used, PAGE);
        assert_eq!(m.read(NEXT), (F192::ZERO, 0));
        assert_eq!(m.read(NEXT), (F192::ZERO, 1));
        assert_eq!(m.read(LAST), (F192::ZERO, 0));
        assert_eq!(m.cell(NEXT), written(F192::ZERO, 2));
        assert_eq!(m.unwritten_reads, [NEXT]);
        assert_eq!((m.used, m.counts), (PAGE + 1, 2));
    }

    #[test]
    fn conflict_in_any_limb_preserves_the_original_cell_and_its_neighbor() {
        let p = program();
        let mut m = memory(&p);
        m.at_pc(1);
        m.hint(Some("Alloc"));
        let had = F192::new(1, 2, 3);
        assert_eq!(m.put_counted(LAST, F192::ONE), Ok(0));
        assert_eq!(m.put_counted(NEXT, had), Ok(0));
        assert_eq!(m.put_counted(NEXT, had), Ok(1));
        for new in [F192::new(0, 2, 3), F192::new(1, 0, 3), F192::new(1, 2, 0)] {
            let err = m.store(NEXT, new).unwrap_err();
            assert_eq!(err.pc, 1);
            assert_eq!(err.site, "main (line 11)");
            assert_eq!(
                err.fault,
                Fault::Conflict {
                    cell: NEXT,
                    had,
                    new,
                    hint: Some("Alloc")
                }
            );
            assert_eq!(m.cell(LAST), written(F192::ONE, 1));
            assert_eq!(m.cell(NEXT), written(had, 2));
            assert_eq!((m.used, m.pages.len(), m.counts), (PAGE + 1, 2, 2));
        }
    }

    #[test]
    fn serial_set_keeps_both_sides_of_a_page_boundary() {
        let p = program();
        let e = execute_as(&p, &[], [F192::ZERO, F192::ONE], &mut Vec::new(), false).unwrap();
        assert_eq!((e.cycles, e.mem_used, e.mem.len()), (3, PAGE + 1, 2 * PAGE));
        assert_eq!(e.mem.cell(PAGE - 1), written(F192::new(11, 0, 0), 2));
        assert_eq!(e.mem.cell(PAGE), written(F192::new(22, 0, 0), 1));
        assert_eq!(e.mem.cell(PAGE + 1), Cell::UNWRITTEN);
    }
}
