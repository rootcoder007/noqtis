# SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
# Copyright 2026 Vansh Singh Ruhela (rootcoder007)
# The mdoc manual pages in man/, installed with the library so that
# `man noqtis`, `man nqsign` and `man nqvrfy` work offline. A page that
# documents several functions is also installed under each other name.
set(NQMANDIR ${PROJECT_SOURCE_DIR}/man)

file(GLOB NQMAN1 ${NQMANDIR}/*.1)
file(GLOB NQMAN3 ${NQMANDIR}/*.3)
file(GLOB NQMAN5 ${NQMANDIR}/*.5)
file(GLOB NQMAN7 ${NQMANDIR}/*.7)
install(FILES ${NQMAN1} DESTINATION ${CMAKE_INSTALL_MANDIR}/man1)
install(FILES ${NQMAN3} DESTINATION ${CMAKE_INSTALL_MANDIR}/man3)
install(FILES ${NQMAN5} DESTINATION ${CMAKE_INSTALL_MANDIR}/man5)
install(FILES ${NQMAN7} DESTINATION ${CMAKE_INSTALL_MANDIR}/man7)

# page:other names
set(NQMANAKA
  "nqsign:nqsignd,nqvrfy,nqskg,nqskgd,nqssize,nqsname,nqsfind"
  "nqenc:nqencd,nqdec,nqkkg,nqkkgd,nqksize,nqkname,nqkfind"
  "nqhash:nqhini,nqhupd,nqhfin,nqhlen,nqhmac"
  "nqsignmu:nqsmu,nqvrfymu"
  "nqsini:nqvini,nqsupd,nqsfin,nqvfin"
  "nqpwenc:nqpwdec,nqpwenc2,nqpbkdf2"
  "nqkseal:nqkopen"
  "nqkfeini:nqkfeupd,nqkfefin,nqkfdini,nqkfdupd,nqkfdfin,nqkfkini"
  "nqunlk:nqukseal,nqukopen,nqukinfo,nqukfac,nqukcal,nqukkey,nqukp11,nqukp11at,nqukfido,nqukfidopin"
  "nqrep:nqrepn,nqrepi,nqrepfree"
  "nqtsput:nqtsreq"
  "nqinsp:nqfiles"
  "nqdsse:nqdssevrfy"
  "nqcard:nqcardvrfy"
  "nqprove:nqchkp"
  "nqseal2:nqcapid,nqseal3"
  "nqerr:nqver"
  "nqarmenc:nqarmlen,nqarmdec"
  "nqcmssign:nqcmsvrfy,nqcmsenc,nqcmsdec"
  "nqersput:nqersreq"
  "nqkmeini:nqkmhlen,nqkmpeek,nqkmeupd,nqkmefin,nqkmdini,nqkmdupd,nqkmdfin"
  "nqksadd:nqkslist,nqksget,nqkscert,nqkscput,nqkstrust,nqksdel,nqksexp,nqksimp,nqksurl"
  "nqkstmt:nqkexp"
  "nqkt:nqktini,nqktupd,nqktfin"
  "nqp11open:nqp11close,nqp11why,nqp11toks,nqp11login,nqp11keys,nqp11pub,nqp11sign,nqp11dec,nqp11gen,nqp11seal"
  "nqpgpgen:nqpgpinfo,nqpgpsign,nqpgpvrfy,nqpgpenc,nqpgpdec,nqpgparm,nqpgpdearm,nqpgpbeg,nqpgpupd,nqpgpsend,nqpgpvend"
  "nqrand:nqsetrng"
  "nqseal:nqsealwhy"
  "nqsivenc:nqsivdec,nqgsivenc,nqgsivdec,nqcha20"
  "nqsmsign:nqsmvrfy,nqsmenc,nqsmdec"
  "nqx5self:nqx5kem,nqx5info"
  "nqtlnew:nqtlct,nqtlopt,nqtlinf,nqtlsrc,nqtlhs,nqtlwr,nqtlrd,nqtlend,nqtlwhy,nqtlfree"
  "nqhreq:nqhhdr,nqhfree"
  "nqdnew:nqdparse,nqdload,nqdjson,nqdsave,nqdrfree,nqdlen,nqdat,nqdkey,nqdput,nqdset,nqddel,nqdsrc,nqdsha"
  "nqdchk:nqdrepn,nqdrepi,nqdrepj,nqdrepfree"
  "nqdinfer:nqdschk"
  "nqdstats:nqddrift,nqddriftat,nqddcal"
  "nqdcommit:nqdreveal,nqdcite"
  "nqdpack:nqdunpack"
  "nqdchunk:nqdpiece,nqdpieceat"
  "nqdenv:nqdenvcfg,nqdenvput,nqdenvlike,nqdenvdiff"
  "nqdaddr:nqdvrfy,nqdfld,nqdrslv,nqdrsp,nqdwb"
  "nqsetal:nqdsetal"
  "nqsettmp:nqdsettmp"
  "nqsxmk:nqsxchk,nqsxsz"
  "nqgr:nqidkg,nqidfp,nqidkp,nqidkpi,nqgrnew,nqgrjoin,nqgrcmt,nqgrout,nqgrmerge,nqgrdrop,nqgrenc,nqgrdec,nqgrinfo,nqgrmem,nqgrxp,nqgrsave,nqgrload,nqgrfree")
foreach(e ${NQMANAKA})
  string(REPLACE ":" ";" e "${e}")
  list(GET e 0 page)
  list(GET e 1 names)
  string(REPLACE "," ";" names "${names}")
  # each other name is a relative symbolic link to the real page, as
  # Debian and Fedora package man aliases (183 full copies were rpmlint's
  # files-duplicated-waste); Windows, with no reliable links, gets copies
  # the man3 folder at install time: an absolute CMAKE_INSTALL_MANDIR
  # (Gentoo's cmake.eclass, nixpkgs) stands as given, as install(FILES)
  # takes it; a relative one is under the prefix
  if(IS_ABSOLUTE "${CMAKE_INSTALL_MANDIR}")
    set(m3 "${CMAKE_INSTALL_MANDIR}/man3")
  else()
    set(m3 "\${CMAKE_INSTALL_PREFIX}/${CMAKE_INSTALL_MANDIR}/man3")
  endif()
  foreach(n ${names})
    if(WIN32)
      install(FILES ${NQMANDIR}/${page}.3 DESTINATION
              ${CMAKE_INSTALL_MANDIR}/man3 RENAME ${n}.3)
    else()
      install(CODE "file(CREATE_LINK ${page}.3
        \"\$ENV{DESTDIR}${m3}/${n}.3\"
        SYMBOLIC)")
    endif()
  endforeach()
endforeach()
