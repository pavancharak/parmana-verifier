# Chapter 15: What was not verified


- The owner's key has not been generated, and no token has been bought or tested.
- The token store price was not checked live. Prices vary by region and by seller.
- The touch requirement for hardware signing is not confirmed by a source.
- CI results for PR #59 and PR #60 are not recorded here.
- The Python CLI was tested by calling `main()`, not by running an installed command.
- No real owner signature exists. Every signature in the repository was made with the sample key or with a throwaway test key.
- The site was not reviewed page by page visually after the last changes.
- The external connector path in parmana-core has not been run against a deployed Parmana.
- The policy evaluation and release inside parmana-core's `runtime.execute` were not read.
