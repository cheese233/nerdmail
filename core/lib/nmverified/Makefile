# Coq project for the NerdMail verified core.
#
# `make -C lib/nmverified` type-checks every theory through coq_makefile and
# then regenerates lib/nmverified_ocaml/ (NmTime, NmPerms, NmCert, NmPad,
# NmNonce, NmMkem, NmLog and Nmsimd_ref), which is checked in so that
# `dune build` needs no Coq installation.
#
# Extraction runs in the scratch directory $(EXTRACTDIR).  Coq's extraction
# emits a few (empty or unreferenced) modules for the standard library; only
# the modules listed in $(COQMODULES) are copied out, under the names in
# $(MODULES).  The one rename is NmSimd -> Nmsimd_ref: the theory file is
# named NmSimd.v (docs/NMSIMD.md §2) while the public reference module is
# Nmsimd_ref.  The copied modules are then compiled with `ocamlc -c` in an
# otherwise empty directory: that is the check that the extracted code
# depends only on the OCaml standard library.

COQPROJECT  := _CoqProject
COQMAKEFILE := Makefile.coq
EXTRACTDIR  := .extract
OUTDIR      := ../nmverified_ocaml
MODULES     := NmTime NmPerms NmCert NmPad NmNonce NmMkem NmLog Nmsimd_ref NmGen NmLc
COQMODULES  := NmTime NmPerms NmCert NmPad NmNonce NmMkem NmLog NmSimd NmGen NmLc

all: coq extract

coq: $(COQMAKEFILE)
	$(MAKE) -f $(COQMAKEFILE) all

$(COQMAKEFILE): $(COQPROJECT)
	coq_makefile -f $(COQPROJECT) -o $(COQMAKEFILE)

extract: coq
	rm -rf $(EXTRACTDIR)
	mkdir -p $(EXTRACTDIR)
	cd $(EXTRACTDIR) && coqc -q -Q ../theories "" ../theories/NmExtract.v
	@# stdlib-only proof: compile the modules alone, in a clean directory
	mkdir -p $(EXTRACTDIR)/pkg
	@set -e; i=1; for m in $(MODULES); do \
	  c=$$(echo $(COQMODULES) | cut -d' ' -f$$i); \
	  cp $(EXTRACTDIR)/$$c.ml $(EXTRACTDIR)/pkg/$$m.ml; \
	  cp $(EXTRACTDIR)/$$c.mli $(EXTRACTDIR)/pkg/$$m.mli; \
	  i=$$((i+1)); \
	done
	@# Coq's extraction emits "open Datatypes" for modules that use lists; the
	@# generated code only references the OCaml standard library, so the line is
	@# removed (deterministic, same post-processing as scripts/check-coq.sh).
	@for m in $(MODULES); do \
	  sed -i '/^open Datatypes$$/d' $(EXTRACTDIR)/pkg/$$m.ml $(EXTRACTDIR)/pkg/$$m.mli; \
	done
	cd $(EXTRACTDIR)/pkg && for m in $(MODULES); do ocamlc -c $$m.mli && ocamlc -c $$m.ml; done
	mkdir -p $(OUTDIR)
	@for m in $(MODULES); do \
	  for f in $$m.ml $$m.mli; do \
	    if [ -f $(EXTRACTDIR)/pkg/$$f ]; then cp $(EXTRACTDIR)/pkg/$$f $(OUTDIR)/$$f; fi; \
	  done; \
	done
	rm -rf $(EXTRACTDIR)

clean:
	rm -rf $(EXTRACTDIR)
	rm -f $(COQMAKEFILE) theories/*.vo theories/*.vos theories/*.vok \
	      theories/*.glob theories/.coqdeps.d

.PHONY: all coq extract clean