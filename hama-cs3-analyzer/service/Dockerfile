FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HAMA_DATA_DIR=/var/lib/hama
RUN apt-get update && apt-get install -y --no-install-recommends openjdk-21-jre-headless curl unzip zip build-essential && rm -rf /var/lib/apt/lists/*
ENV ANDROID_HOME=/opt/android-sdk ANDROID_SDK_ROOT=/opt/android-sdk
RUN mkdir -p /opt/android-sdk/cmdline-tools /tmp/android-cmdline && \
    curl -fsSL https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip -o /tmp/android-tools.zip && \
    unzip -q /tmp/android-tools.zip -d /tmp/android-cmdline && \
    mv /tmp/android-cmdline/cmdline-tools /opt/android-sdk/cmdline-tools/latest && \
    yes | /opt/android-sdk/cmdline-tools/latest/bin/sdkmanager --sdk_root=/opt/android-sdk --licenses >/dev/null 2>&1 || true
RUN /opt/android-sdk/cmdline-tools/latest/bin/sdkmanager --sdk_root=/opt/android-sdk "platforms;android-34" "build-tools;34.0.0"
ENV PATH="/opt/android-sdk/build-tools/34.0.0:/opt/android-sdk/platform-tools:/opt/android-sdk/cmdline-tools/latest/bin:${PATH}"
WORKDIR /opt/hama
COPY requirements.txt /opt/hama/hama-cs3-analyzer/requirements.txt
RUN pip install --no-cache-dir -r /opt/hama/hama-cs3-analyzer/requirements.txt
COPY service/requirements.txt /opt/hama/service/requirements.txt
RUN pip install --no-cache-dir -r /opt/hama/service/requirements.txt
RUN mkdir -p /opt/hama/tools && \
    curl -fsSL https://github.com/iBotPeaches/Apktool/releases/download/v3.0.3/apktool_3.0.3.jar -o /opt/hama/tools/apktool.jar && \
    printf '#!/bin/sh\nexec java -Xmx2g -jar /opt/hama/tools/apktool.jar "$@"\n' > /usr/local/bin/apktool && chmod +x /usr/local/bin/apktool && \
    curl -fsSL https://github.com/skylot/jadx/releases/download/v1.5.7/jadx-1.5.7.zip -o /tmp/jadx.zip && \
    unzip -q /tmp/jadx.zip -d /opt/hama/tools/jadx && ln -s /opt/hama/tools/jadx/bin/jadx /usr/local/bin/jadx && rm /tmp/jadx.zip
COPY analyzer/ /opt/hama/hama-cs3-analyzer/analyzer/
COPY service/ /opt/hama/hama-cs3-analyzer/service/
WORKDIR /opt/hama/hama-cs3-analyzer
RUN useradd --system --uid 10001 hama && mkdir -p /var/lib/hama && chown -R hama:hama /var/lib/hama
USER hama
EXPOSE 8000
CMD ["uvicorn", "service.app:app", "--host", "0.0.0.0", "--port", "8000"]
