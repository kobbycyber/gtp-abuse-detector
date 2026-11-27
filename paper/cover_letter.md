# Cover letter (draft)

To the Editor-in-Chief, *Computers & Security*

Dear Editor,

We submit the manuscript "Detecting bare-nested GTP-U tunnels that packet dissectors do not decode" for consideration as a research article in *Computers & Security*.

GTP-U carries all 5G subscriber traffic between base stations and the User Plane Function without authentication or integrity protection of its own. When a second GTP-U header is placed directly after the outer one, common passive analysers do not decode it, because they choose a G-PDU's inner protocol from its first payload octet. With pinned releases of Zeek, Suricata with an Emerging Threats Open ruleset, and tshark, none of fifteen bare framings written from the 3GPP specifications was reported as a nested tunnel, and the outputs could not be told apart from those for benign non-IP payloads.

The paper presents a passive detector that recovers the GTP-U payload from the outer header's own Length field and extension-header chain, re-dissects it behind a byte-level gate and accepts an inner packet only if it is a structurally valid IP datagram. A controlled ablation shows that recovery alone accounts for bare-nested detection. The evaluation goes beyond the authors' generator: packets written octet by octet from TS 29.281 and TS 38.415, one million random payloads, the packet captures of an external 5G dataset, and live runs in an isolated Open5GS and UERANSIM core in which the UPF receives the injected packets. In those runs the UPF rejected bare-nested packets but forwarded the other attack classes, which places the result as a monitoring-visibility contribution. Blind spots are measured and reported.

We believe the work fits the journal's scope in network security and intrusion detection, and its emphasis on reproducible, version-pinned evidence. The detector, testbed, evaluation scripts and the result files of every experiment are released under the MIT licence.

All experiments involving generated attack traffic were confined to an isolated laboratory, and no generated traffic left it. The use of generative AI tools in preparing the work is declared in the manuscript. The authors declare no competing interests. This manuscript is not under consideration by any other journal.

Yours sincerely,

Joseph Kwabena Fiagbor, on behalf of the authors
Department of Computer Science, Kwame Nkrumah University of Science and Technology, Kumasi, Ghana
