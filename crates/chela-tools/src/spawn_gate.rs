//! Pure ordering for spawn admission. Written fresh.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chosen {
    Subagent,
    Fork,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Down {
    None,
    Subagent,
    Proposal,
    Refused,
}

pub struct GateInput {
    pub halted: bool,
    pub budget_refusal: bool,
    pub cap_room: bool,
    pub unattended: bool,
    pub write_capable: bool,
    pub chosen: Chosen,
}

#[derive(Clone, Copy, Debug)]
pub struct Decision {
    pub chosen: Chosen,
    pub downgraded_to: Down,
    pub reason: &'static str,
}

#[must_use]
pub fn decide(input: &GateInput) -> Decision {
    let (downgraded_to, reason) = if input.halted {
        (Down::Refused, "stop")
    } else if input.budget_refusal {
        (Down::Refused, "budget")
    } else if !input.cap_room {
        (Down::Refused, "cap")
    } else if input.unattended && input.write_capable {
        (Down::Proposal, "unattended")
    } else if input.chosen == Chosen::Fork {
        (Down::Subagent, "fork_unavailable")
    } else {
        (Down::None, "allowed")
    };
    Decision {
        chosen: input.chosen,
        downgraded_to,
        reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t_decide_table() {
        for mask in 0..32u8 {
            let bit = |i| mask & (1u8 << i) != 0u8;
            for chosen in [Chosen::Subagent, Chosen::Fork] {
                let d = decide(&GateInput {
                    halted: bit(0),
                    budget_refusal: bit(1),
                    cap_room: !bit(2),
                    unattended: bit(3),
                    write_capable: bit(4),
                    chosen,
                });
                let expected = [
                    (bit(0), (Down::Refused, "stop")),
                    (bit(1), (Down::Refused, "budget")),
                    (bit(2), (Down::Refused, "cap")),
                    (bit(3) && bit(4), (Down::Proposal, "unattended")),
                    (chosen == Chosen::Fork, (Down::Subagent, "fork_unavailable")),
                    (true, (Down::None, "allowed")),
                ];
                assert_eq!(d.chosen, chosen);
                assert_eq!(
                    (d.downgraded_to, d.reason),
                    expected.into_iter().find(|(yes, _)| *yes).unwrap().1
                );
            }
        }
    }
}
