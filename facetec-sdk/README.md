# FaceTec SDK

1. Download the custom server SDK from <https://dev.facetec.com/configuration-wizard?platform=server>, extract it into `facetec-sdk`.
    - Wizard config
        - MongoDB
        - No debug logging
        - HTTPS usage logs
        - No postman init
2. Run `bash sync.sh` in `facetec-sdk` to prepare templates on S3.
3. Update `FACETEC_SDK_VERSION` variable in `facesign-service/scripts/enclave-build.ash`
4. Follow next steps in `facesign` repo to create patches for FLE and other required stuff.
   Never edit `main.patch` by hand. Generate it in that repo:

   ```bash
   git diff origin/master..origin/custom -- . ':!.gitignore' > <this repo>/facetec-sdk/main.patch
   ```

   For a change that isn't merged yet, put its branch in place of `origin/custom`. `.gitignore` is
   left out because FaceTec's sources in the Docker build have no such file.
