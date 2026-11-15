# Coq project for the NerdMail verified core.
#
# `make -C lib/nmverified` type-checks every theory through coq_makefile and
# then regenerates lib/nmverified_ocaml/ (NmTime, NmPerms, NmCert, NmPad,
# NmNonce, NmMkem, NmLog), which is checked in so that `dune build` needs no Coq
# installation.
#
# Extraction runs in the scratch directory $(EXTRACTDIR).  Coq's extraction
# emits a few (empty or unreferenced) modules for the standard library; only
# NmTime/NmPerms/NmCert/NmPad/NmNonce/NmMkem/NmLog are copied out.  The copied modules are then compiled
# with `ocamlc -c` in an otherwise empty directory: that is the check that the
# extracted code depends only on the OCaml standard library.

COQPROJECT  := _CoqProject
COQMAKEFILE := Makefile.coq
EXTRACTDIR  := .extract
OUTDIR      := ../nmverified_ocaml
MODULES     := NmTime NmPerms NmCert NmPad NmNonce NmMkem NmLog

all: coq extract

coq: $(COQMAKEFILE)
	$(MAKE) -f $(COQMAKEFILE) all

$(COQMAKEFILE): $(COQPROJECT)
	coq_makefile -f $(COQPROJECT) -o $(COQMAKEFILE)

extract: coq
	rm -rf $(EXTRACTDIR)
	mkdir -p $(EXTRACTDIR)
	cd $(EXTRACTDIR) && coqc -q -Q ../theories "" ../theories/NmExtract.v
	@# stdlib-only proof: compile the seven modules alone, in a clean directory
	mkdir -p $(EXTRACTDIR)/pkg
	@for m in $(MODULES); do cp $(EXTRACTDIR)/$$m.ml $(EXTRACTDIR)/$$m.mli $(EXTRACTDIR)/pkg/; done
	cd $(EXTRACTDIR)/pkg && for m in $(MODULES); do ocamlc -c $$m.mli && ocamlc -c $$m.ml; done
	mkdir -p $(OUTDIR)
	@for m in $(MODULES); do \
	  for f in $$m.ml $$m.mli; do \
	    if [ -f $(EXTRACTDIR)/$$f ]; then cp $(EXTRACTDIR)/$$f $(OUTDIR)/$$f; fi; \
	  done; \
	done
	rm -rf $(EXTRACTDIR)

clean:
	rm -rf $(EXTRACTDIR)
	rm -f $(COQMAKEFILE) theories/*.vo theories/*.vos theories/*.vok \
	      theories/*.glob theories/.coqdeps.d

.PHONY: all coq extract clean
