#[cfg(test)]
mod linked_cells {
    use super::*;

    fn program() -> Program {
        Program::from(isa::CompiledProgram {
            prog: vec![Op::Xor { a: 0, b: 0, c: 0 }; 4],
            hints: Default::default(),
            main_frame: 6,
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

    #[test]
    fn repeated_links_across_pages_append_in_order() {
        let p = program();
        let mut m = memory(&p);
        let (a, b) = (65_535, 65_536);
        m.link(1, a);
        m.bump(a);
        m.deref_cell(a, b).unwrap();
        m.link(b, 2);
        m.deref_cell(b, a).unwrap();
        assert_eq!(m.links[&a], [1, b, b]);
        assert_eq!(m.links[&b], [a, 2, a]);
        assert_eq!(m.links[&1], [a]);
        assert_eq!(m.links[&2], [b]);
        assert_eq!(m.links.len(), 4);
        assert_eq!((m.used, m.pages.len(), m.counts), (65_537, 2, 1));
        for (i, count) in [(a, 1), (b, 0)] {
            let c = m.cell(i);
            assert_eq!((c.state, c.word, c.count), (State::Linked, F192::ZERO, count));
        }
        assert_eq!(m.cell(a - 1), Cell::UNWRITTEN);
        assert!(m.unwritten_reads.is_empty());
    }

    #[test]
    fn a_self_link_appends_both_directions_to_the_same_list() {
        let p = program();
        let mut m = memory(&p);
        m.deref_cell(3, 3).unwrap();
        assert_eq!(m.links[&3], [3, 3]);
        let before = m.cell(3);
        assert_eq!(before.state, State::Linked);
        m.deref_cell(3, 3).unwrap();
        assert_eq!(m.links[&3], [3, 3, 3, 3]);
        assert_eq!(m.cell(3), before);
    }

    #[test]
    fn direct_link_preserves_a_written_endpoint() {
        // Exercise the helper outside the narrower conditions of deref_cell.
        let p = program();
        let mut m = memory(&p);
        m.put_counted(2, F192::new(7, 8, 9)).unwrap();
        let before = m.cell(2);
        m.link(1, 2);
        assert_eq!(m.cell(2), before);
        assert_eq!(m.cell(1).state, State::Linked);
        assert_eq!(m.links[&1], [2]);
        assert_eq!(m.links[&2], [1]);
    }

    #[test]
    fn deref_copies_a_written_value_from_either_side_without_linking() {
        let p = program();
        for (from, to, value) in [(1, 2, F192::ZERO), (2, 1, F192::new(3, 4, 5))] {
            let mut m = memory(&p);
            m.put_counted(from, value).unwrap();
            m.deref_cell(1, 2).unwrap();
            m.deref_cell(1, 2).unwrap();
            assert!(m.links.is_empty());
            assert_eq!((m.cell(from).word, m.cell(from).count), (value, 1));
            let c = m.cell(to);
            assert_eq!((c.state, c.word, c.count), (State::Written, value, 0));
        }
    }

    #[test]
    fn deref_of_different_written_values_checks_the_second_cell() {
        let p = program();
        let mut m = memory(&p);
        m.put(1, F192::ONE).unwrap();
        m.put(2, F192::ZERO).unwrap();
        let before = [m.cell(1), m.cell(2)];
        let err = m.deref_cell(1, 2).unwrap_err();
        assert_eq!(
            err.fault,
            Fault::Conflict {
                cell: 2,
                had: F192::ZERO,
                new: F192::ONE,
                hint: None
            }
        );
        assert_eq!([m.cell(1), m.cell(2)], before);
        assert!(m.links.is_empty());
    }

    #[test]
    fn a_later_write_reaches_both_neighbors() {
        let p = program();
        let mut m = memory(&p);
        m.deref_cell(1, 2).unwrap();
        m.deref_cell(2, 3).unwrap();
        m.put_counted(2, F192::ONE).unwrap();
        for (i, count) in [(1, 0), (2, 1), (3, 0)] {
            let c = m.cell(i);
            assert_eq!((c.state, c.word, c.count), (State::Written, F192::ONE, count));
        }
        assert!(m.links.is_empty());
    }
}
