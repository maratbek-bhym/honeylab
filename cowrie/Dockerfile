FROM cowrie/cowrie:3.1.10

USER 0:0
COPY --chown=0:0 etc/cowrie.cfg /etc/cowrie/cowrie.cfg
COPY --chown=0:0 etc/userdb.txt /honeylab/etc/userdb.txt
COPY --chown=0:0 plugin/honeylab.py /cowrie/cowrie-git/src/cowrie/output/honeylab.py
COPY --chown=0:0 fakefs /honeylab/fakefs
COPY --chown=0:0 build_fs.py /honeylab/build_fs.py
RUN ["/cowrie/cowrie-env/bin/python3", "/honeylab/build_fs.py", "/honeylab/fakefs", "/honeylab/fs.pickle"]
USER 999:999
