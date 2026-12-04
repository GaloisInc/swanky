use swanky_channel::Channel;
use swanky_error::{ErrorKind, Result, ensure};
use swanky_field_traits::{FiniteField, IsSubFieldOf};
use swanky_party::ty_eq::{EqualityProposition, Witness};

use crate::{
    DietMacAndCheese,
    backend_trait::BackendT,
    party::{Party, Prover},
    svole_trait::SvoleT,
};

use super::{
    comm::{CommittedCrossTerms, CommittedWitness},
    r1cs::R1CS,
};

pub(super) struct ComittedAcc<B: BackendT> {
    pub wit: Vec<B::Wire>, // commitment to witness
    pub err: Vec<B::Wire>, // commitment to error term
}

pub(super) struct Trace<B: BackendT> {
    pub old: ComittedAcc<B>,
    pub new: ComittedAcc<B>,
}

pub(super) fn collapse_trace<B: BackendT>(
    backend: &mut B,
    trace: &[Trace<B>],
    x: B::FieldElement,
) -> Result<(Vec<B::Wire>, Vec<B::Wire>)> {
    let mut lhs = Vec::with_capacity(trace.len() + 1);
    let mut rhs = Vec::with_capacity(trace.len() + 1);
    for tr in trace {
        lhs.push(tr.old.combine(backend, x)?);
        rhs.push(tr.new.combine(backend, x)?);
    }
    Ok((lhs, rhs))
}

impl<B: BackendT> ComittedAcc<B> {
    /// Verify a committed accumulator using the underlaying proof system
    ///
    /// The accumulator may have junk at the end (which is not verfied)
    /// for an honest prover this junk will be zero, however it is
    /// not required to enforce this for soundness.
    pub fn verify(
        &self,
        backend: &mut B,
        r1cs: &R1CS<B::FieldElement>,
        channel: &mut Channel,
    ) -> Result<()> {
        ensure!(
            self.wit.len() >= r1cs.dim(),
            ErrorKind::OtherError,
            "witness dimension too small"
        );
        ensure!(
            self.err.len() >= r1cs.rows(),
            ErrorKind::OtherError,
            "error dimension too small"
        );

        let u = &self.wit[0];

        for (row, err) in r1cs.rows.iter().zip(self.err.iter()) {
            let (l, r, o) = row.eval_commit(backend, &self.wit)?;
            let m = backend.mul(&l, &r, channel)?;
            let t = backend.mul(&o, u, channel)?;
            let m = backend.sub(&m, &t)?;
            let m = backend.sub(&m, err)?;
            backend.assert_zero(&m, channel)?;
        }

        Ok(())
    }

    pub fn combine(&self, backend: &mut B, x: B::FieldElement) -> Result<B::Wire> {
        let mut cs = self.wit.iter().chain(self.err.iter());
        let mut y: B::Wire = backend.copy(cs.next().unwrap())?;
        for c in cs {
            y = backend.mul_constant(&y, x)?;
            y = backend.add(&y, c)?;
        }
        Ok(y)
    }

    pub fn fold_witness(
        &self,
        backend: &mut B,
        chl: <B as BackendT>::FieldElement,
        cxt: &CommittedCrossTerms<B>,
        wit: &CommittedWitness<B>,
    ) -> Result<Self> {
        debug_assert_eq!(self.err.len(), cxt.terms.len());
        debug_assert_eq!(self.wit.len(), wit.wit.len());

        let mut nerr = Vec::with_capacity(self.err.len());
        let mut nwit = Vec::with_capacity(self.wit.len());

        // err' = err + r * T
        for (e, t) in self.err.iter().zip(cxt.terms.iter()) {
            let r = backend.mul_constant(t, chl)?;
            let r = backend.add(&r, e)?;
            nerr.push(r);
        }

        // wit' = r * wit2 + wit1
        for (w1, w2) in self.wit.iter().zip(wit.wit.iter()) {
            let r = backend.mul_constant(w2, chl)?;
            let r = backend.add(&r, w1)?;
            nwit.push(r);
        }

        Ok(Self {
            wit: nwit,
            err: nerr,
        })
    }
}

impl<P: Party, V: IsSubFieldOf<F>, F: FiniteField, SvoleF: SvoleT<P, V, F>>
    ComittedAcc<DietMacAndCheese<P, V, F, SvoleF>>
where
    F::PrimeField: IsSubFieldOf<V>,
{
    pub fn value(
        &self,
        ev: Witness<impl EqualityProposition<P, Prover>>,
        clause: &R1CS<V>,
    ) -> Accumulator<V> {
        let mut wit = Vec::with_capacity(clause.dim());
        let mut err = Vec::with_capacity(clause.rows());

        debug_assert!(self.wit.len() >= clause.dim());
        debug_assert!(self.err.len() >= clause.rows());

        for w in self.wit.iter().take(clause.dim()) {
            wit.push(w.value().into_inner(ev.sym()));
        }

        for e in self.err.iter().take(clause.rows()) {
            err.push(e.value().into_inner(ev.sym()));
        }

        Accumulator { wit, err }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
// Nova-style accumulator
pub(super) struct Accumulator<F: FiniteField> {
    pub wit: Vec<F>, // extended witness
    pub err: Vec<F>, // error term
}

impl<F: FiniteField> Accumulator<F> {
    // Computes an arbitrary fixed accumulator
    // in the acculuation language defined by the R1CS relation
    pub(crate) fn init(rel: &R1CS<F>) -> Self {
        // the extended witness is fixed to zero, the constant is zero, everything is linear
        let acc = Self {
            wit: vec![F::zero(); rel.dim()],
            err: vec![F::zero(); rel.rows()],
        };
        debug_assert!(acc.check(rel));
        acc
    }
}

impl<F: FiniteField> Accumulator<F> {
    // Checks membership of the accumulator language.
    //
    // Note the lack of constant (1) check. This is intentional.
    pub(crate) fn check(&self, r1cs: &R1CS<F>) -> bool {
        if r1cs.rows() != self.err.len() {
            return false;
        }

        if r1cs.dim() != self.wit.len() {
            return false;
        }

        let u = self.wit[0];

        for (row, err) in r1cs.rows.iter().zip(self.err.iter().copied()) {
            let (l, r, o) = row.eval(&self.wit);
            if l * r != u * o + err {
                return false;
            }
        }
        true
    }

    pub fn combine<B: BackendT<FieldElement = F>>(
        &self,
        backend: &mut B,
        x: B::FieldElement,
    ) -> Result<B::Wire> {
        let mut cs = self.wit.iter().chain(self.err.iter()).copied();
        let mut y = cs.next().unwrap();
        for c in cs {
            y *= x;
            y += c;
        }
        backend.input_public(y)
    }
}
