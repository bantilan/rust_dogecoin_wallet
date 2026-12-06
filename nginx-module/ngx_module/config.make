# dogecoin-pq-wallet make hook: `make modules` rebuilds the cdylib
# through cargo (a no-op when fresh) and refreshes the objs/
# copy nginx loads. The `modules:` prerequisite merges with
# any the generated rules declare.
DOGE_WALLET_DIR=`cd $ngx_addon_dir/.. && pwd`

cat << END                                            >> $NGX_MAKEFILE

# dogecoin-pq-wallet (cargo-owned binary).
DOGE_WALLET_DIR = $DOGE_WALLET_DIR
DOGE_WALLET_SO = $NGX_OBJS/ngx_http_dogecoin_pq_wallet_module.so

modules: \$(DOGE_WALLET_SO)

\$(DOGE_WALLET_SO): FORCE
	cd \$(DOGE_WALLET_DIR) && cargo build --release -p ngx-dogecoin-pq-wallet
	cp \$(DOGE_WALLET_DIR)/../target/release/libngx_dogecoin_pq_wallet.so \$@

FORCE:

END
